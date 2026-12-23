# frozen_string_literal: true

require "socket"
require_relative "ip"
require_relative "config"
require_relative "conn_limiter"
require_relative "auth_throttle"
require_relative "rate_limiter"
require_relative "denylist"
require_relative "known_sources"
require_relative "transcript"
require_relative "probe_signatures"
require_relative "honeypot_session"
require_relative "tls"
require_relative "ops_sync"

module MailOnRails
  module Netserv
    # Listener scaffolding shared by the SMTP and IMAP servers: one accept
    # thread per listener spec, one thread per connection, connection caps,
    # per-IP anti-abuse state, and TLS material handling. Keeping this in
    # one place means the flood, lockout and TLS-accept behavior cannot
    # drift apart between the two protocols (it did once: the IMAP fork
    # missed every per-IP protection SMTP grew).
    #
    # Sessions do not run on the accept threads. Each accepted socket gets
    # its own thread: the tarpit delay the RateLimiter handed out is slept
    # there first, then the implicit-TLS handshake (bounded by
    # HANDSHAKE_TIMEOUT so a connected-but-silent peer can't park the
    # thread and leak its ConnLimiter slot), then the protocol session
    # doing plain blocking IO under its own idle timeout.
    #
    # The ConnLimiter, AuthThrottle, RateLimiter and Denylist all live on
    # the accept side, so the connection caps (process-wide and per-IP),
    # the per-IP auth-failure lockout, the per-IP connection rate and the
    # admin ban list stay exact process-wide.
    #
    # Subclasses define MAX_CONNECTIONS (plus the per-IP constants below)
    # and the protocol specifics: protocol_name, busy_line (sent when the
    # connection cap is hit), listener_label(spec), session_class, and
    # optionally locked_line. TLS (material, context, accept) is the shared
    # Netserv::Tls; the daemons resolve the per-protocol material at boot.
    class Server
      # Reap dead peers at the TCP layer (Postal's timings): first probe
      # after 50s idle, then every 10s, gone after 5 unanswered probes -
      # ~100s to reclaim a half-open connection's ConnLimiter slot instead
      # of waiting out the sessions' 300s idle timeout.
      KEEPALIVE_IDLE = 50
      KEEPALIVE_INTERVAL = 10
      KEEPALIVE_PROBES = 5

      # Per-IP anti-abuse defaults; protocol subclasses override (with
      # env-driven values). nil/0 disables.
      MAX_CONNECTIONS_PER_IP = nil
      AUTH_LOCKOUT_FAILURES = nil
      AUTH_LOCKOUT_SECONDS = 900
      CONN_RATE_LIMIT = nil
      CONN_RATE_WINDOW = 60
      # Absolute cap on one connection's lifetime, seconds. The sessions'
      # read timeouts are per-read, so a peer trickling bytes (slowloris)
      # holds its thread and ConnLimiter slot indefinitely; the reaper
      # thread force-closes anything older than this regardless of how
      # "active" it looks. nil/0 disables; per-listener
      # spec[:session_lifetime] overrides.
      SESSION_LIFETIME = nil

      # Cap on the implicit-TLS handshake, start to finish (Tls.accept's
      # deadline - not a per-read timeout, which a peer trickling its
      # ClientHello a byte at a time never trips). The session's own idle
      # timeout is only set once the session runs - after TLS.accept - so
      # without this bound a connected peer parks its thread and its
      # ConnLimiter slot leaks (TCP keepalive only reaps dead peers, not
      # alive-and-idle ones). Overridable per listener via
      # spec[:handshake_timeout].
      HANDSHAKE_TIMEOUT = 30

      # How long past its handshake allowance (and its tarpit) a
      # connection may still be without a session before the reaper
      # closes it: the second line behind Tls.accept's own deadline, for
      # whatever that loop does not cover. Long enough that the deadline
      # always acts first.
      HANDSHAKE_REAP_MARGIN = 5

      # Cadence of the ops-state sync thread (Netserv::OpsSync), seconds.
      # nil = the live Settings[:ops_sync_interval]; test servers pin a
      # small constant.
      OPS_SYNC_INTERVAL = nil

      # Pause before retrying accept(2) after EMFILE/ENFILE/ENOBUFS/ENOMEM:
      # long enough for a finishing session to return its descriptor,
      # short enough that a recovered listener answers promptly.
      ACCEPT_BACKOFF = 0.1

      # One live connection's registry entry. peer_ip/spec/connected_at are
      # fixed at accept time; thread and session are filled in as the
      # connection comes up (spawn_session / handle). The session reference
      # is what lets #connections report protocol-level state (user, HELO,
      # ...) without the registry having to track it. started_at is the
      # monotonic twin of connected_at - the reaper measures age against a
      # clock a step of the wall clock can't fool. tarpit is the delay the
      # RateLimiter served this connection (nil when none), kept so the ops
      # UI can mark slowed connections live and in the history log. id is
      # the per-listener sequence number that keys the connection's
      # open_connections row. ended_by is set when WE closed the socket -
      # at teardown that is otherwise indistinguishable from the peer
      # dropping. For our own reasons (:shutdown, :kick) the idle
      # accounting must not blame a peer for a connection we cut short;
      # :reaper is the opposite case, a peer that held the connection
      # until one of our bounds ended it (see idle_reason).
      Conn = Struct.new(:thread, :session, :peer_ip, :spec, :connected_at, :started_at, :tarpit, :id, :ended_by)

      # Netserv::Tls speaks Logger (warn/error/info); the store speaks
      # log(level, message). Bridges the two for the TLS reload path.
      StoreLogger = Struct.new(:store) do
        def warn(message) = store.log(:warn, message)
        def error(message) = store.log(:error, message)
        def info(message) = store.log(:info, message)
      end

      def self.run(store, listeners, tls_material)
        new(store, listeners, tls_material).run
      end

      def initialize(store, listeners, tls_material)
        @store = store
        @listeners = listeners
        @tls_material = tls_material
        # The guards keep their per-IP state for the server's lifetime;
        # their limits are lambdas resolved per check, so a settings change
        # retunes them live without wiping counts or lockouts.
        @known_sources = KnownSources.new(store)
        @limiter = ConnLimiter.new(-> { max_connections }, per_ip: -> { max_connections_per_ip },
                                   reserve: -> { reserved_connections },
                                   per_unknown_ip: -> { max_connections_per_unknown_ip },
                                   standing: ->(ip) { @known_sources.standing(ip) })
        @throttle = AuthThrottle.new(limit: -> { auth_lockout_failures },
                                     window: -> { auth_lockout_seconds })
        @rate = RateLimiter.new(limit: -> { conn_rate_limit },
                                window: -> { conn_rate_window })
        @denylist = Denylist.new(store)
        # The ops-state projection (live connections, lockouts, heartbeat,
        # kicks) - see Netserv::OpsSync. Its interval is the class constant
        # when a test server pins one, else the live setting.
        @ops = OpsSync.new(self, store, interval: -> { self.class::OPS_SYNC_INTERVAL })
        # Lifecycle state shared between the accept threads, the connection
        # threads, and the host's boot/shutdown calls.
        @lifecycle = Mutex.new
        @lifecycle_cv = ConditionVariable.new
        @listener_sockets = []
        @listener_threads = []
        @sessions = {} # raw accepted socket => Conn
        @expected_listeners = nil
        @bound_listeners = 0
        @stopping = false
      end

      def run
        # Build the context at boot so TLS problems surface here, not on
        # the first connection.
        @tls = @tls_material && Tls::ContextProvider.new(@tls_material, logger: StoreLogger.new(@store))

        active = @listeners.reject { |spec| spec[:tls] == :implicit && @tls.nil? }
        # The ban list's first load happens here, before any accept: from
        # then on the accept loop only reads the snapshot and the OpsSync
        # tick keeps it fresh (see Netserv::Denylist). Fail-soft - a store
        # error at boot means "no bans yet", retried on the first tick.
        @denylist.refresh!
        # Likewise the sources the connection cap keeps room for
        # (Netserv::KnownSources); until it has loaded nobody is treated
        # as a stranger.
        @known_sources.refresh!
        @lifecycle.synchronize do
          @expected_listeners = active.size
          @lifecycle_cv.broadcast
        end
        threads = active.map do |spec|
          session_spec = spec.slice(:host, :port, :tls, :role, :hostname, :trace,
                                    :handshake_timeout, :session_lifetime, :honeypot_banner).freeze
          Thread.new(spec) { |listener| accept_loop(listener, session_spec) }
        end
        @lifecycle.synchronize { @listener_threads = threads }
        start_session_reaper(active)
        @ops.start
        @store.log(:info, "#{protocol_name} listening: #{@listeners.map { |s| listener_label(s) }.join(", ")}")
        threads.each(&:join)
      end

      # This server's identity in the ops tables (one UUID per instance).
      def listener_id = @ops.listener_id

      # The ports this server was configured to bind (ints), for the
      # listener row.
      def listener_ports
        @listeners.map { |spec| spec[:port] }.compact
      end

      # The accept-side denylist (admin bans); OpsSync kicks live sessions
      # it now matches.
      attr_reader :denylist

      # The sources the connection cap keeps room for; OpsSync keeps it
      # fresh.
      attr_reader :known_sources

      # True once every listener socket is bound - the host process must
      # not report itself healthy before this (a deploy health check that
      # passes with unbound mail ports would resume traffic too early).
      def ready?
        @lifecycle.synchronize { ready_locked? }
      end

      # False once any listener's accept thread has died - a bind failure
      # or a crashed accept loop. accept_loop rescues, logs and ends its
      # own thread while `run` keeps joining the others, so without this
      # probe a server missing one of its ports still looks alive
      # (`ready?` never decrements). Vacuously true before `run` starts
      # the threads: readiness is ready?'s job, this catches death. The
      # Runtime monitor restarts an unhealthy server.
      def healthy?
        @lifecycle.synchronize { @listener_threads.none? { |thread| !thread.alive? } }
      end

      # True once every listener thread has ended (after run started them):
      # the server is over, whether or not shutdown ran. The ops thread
      # stops ticking on this.
      def dead?
        @lifecycle.synchronize { @listener_threads.any? && @listener_threads.none?(&:alive?) }
      end

      # Blocks up to +timeout+ seconds for every listener to bind. False on
      # timeout or shutdown; a listener that died binding never signals, so
      # a boot problem surfaces here rather than hanging the host.
      def wait_ready(timeout = 15)
        deadline = monotonic + timeout
        @lifecycle.synchronize do
          until ready_locked?
            remaining = deadline - monotonic
            return false if remaining <= 0 || @stopping

            @lifecycle_cv.wait(@lifecycle, remaining)
          end
          true
        end
      end

      # Graceful stop: close the listeners (no new connections), give live
      # sessions +drain+ seconds to finish on their own, then force-close
      # the stragglers' sockets - which raises in their blocked reads and
      # unwinds them through their normal ensure paths. Store operations
      # already in progress complete either way (only socket IO raises), so
      # nothing is half-written; an interrupted client reconnects or, for
      # SMTP, retries. No goodbye line is written: sessions may be mid-TLS,
      # and a concurrent write on their SSL socket from this thread is not
      # safe.
      def shutdown(drain: 5)
        listeners = @lifecycle.synchronize do
          @stopping = true
          @lifecycle_cv.broadcast
          @listener_sockets.dup
        end
        listeners.each { |socket| close_quietly(socket) }

        deadline = monotonic + drain
        @lifecycle.synchronize do
          while @sessions.any? && (remaining = deadline - monotonic) > 0
            @lifecycle_cv.wait(@lifecycle, remaining)
          end
        end

        stragglers = @lifecycle.synchronize { @sessions.to_a }
        @store.log(:info, "#{protocol_name} closing #{stragglers.size} sessions after #{drain}s drain") if stragglers.any?
        stragglers.each do |socket, conn|
          conn.ended_by = :shutdown
          close_quietly(socket)
        end
        stragglers.each { |_socket, conn| conn.thread&.join(2) }
        # Last: the ops thread's final cleanup removes this listener's rows
        # so the dashboard does not wait out the stale window.
        @ops.stop
      end

      # Snapshot of the live connections for the ops UI: an array of
      # plain-value Hashes - no sockets or threads escape. Registry fields
      # are copied under the lifecycle lock; the session-side fields (user,
      # protocol state) come from Session#live_info, which reads the
      # session thread's own ivars - racy by design, and a momentarily
      # stale row costs a dashboard nothing.
      def connections
        entries = @lifecycle.synchronize { @sessions.values.map { |conn| [ conn.dup, conn.session ] } }
        entries.map do |conn, session|
          { protocol: protocol_name, connection_id: conn.id, peer_ip: conn.peer_ip,
            port: conn.spec[:port], role: conn.spec[:role],
            connected_at: conn.connected_at,
            tarpit: conn.tarpit }.merge(session ? session.live_info : {})
        end
      end

      # Tells the host the live-connection picture changed, via the
      # MailOnRails.on_connection_activity seam. Called by OpsSync after it
      # has written the changed picture (so a dashboard refresh never
      # races the rows it announces), never from accept or connection
      # threads. Resolved through respond_to? because the netserv tree
      # also boots stdlib-only, without the Rails-glue module attributes.
      # Best-effort: a dashboard hook must never disturb a listener, so
      # exceptions are logged and dropped.
      def notify_activity
        return unless MailOnRails.respond_to?(:on_connection_activity)

        hook = MailOnRails.on_connection_activity
        return unless hook

        @protocol_key ||= protocol_name.downcase.to_sym
        hook.call(@protocol_key)
      rescue StandardError => e
        begin
          @store.log(:warn, "#{protocol_name} connection-activity hook failed: #{e.class}: #{e.message}")
        rescue StandardError
          nil
        end
      end

      # Snapshot of the AuthThrottle's current per-IP lockouts for the ops
      # UI: { ip => seconds remaining }. Refused connections from these
      # addresses never become sessions, so without this they would be
      # invisible to the dashboard.
      def lockouts
        @throttle.locked_ips
      end

      # Force-closes live connections whose peer IP the caller's test
      # matches (an admin ban: the accept-side denylist only stops future
      # connections). Closing the raw socket raises in the session's
      # blocked read and unwinds it through handle's ensure, releasing its
      # limiter slot. Returns how many connections were closed.
      #
      # The matcher runs on a copy of the registry, outside the lifecycle
      # lock: every accept and every connection teardown takes that lock,
      # and the matcher is the caller's code (a ban-list lookup per
      # session, every ops tick). A session that ended in between is
      # closed twice, which is harmless.
      def kick(&matcher)
        live = @lifecycle.synchronize { @sessions.to_a }
        verdicts = {}
        victims = live.select do |_socket, conn|
          ip = conn.peer_ip
          ip && verdicts.fetch(ip) { verdicts[ip] = matcher.call(ip) }
        end
        victims.each do |socket, conn|
          conn.ended_by = :kick
          close_quietly(socket)
        end
        victims.size
      end

      # Reloads the denylist from the store right now, bypassing its poll
      # interval - the Rails side calls this (via Runtime) after a
      # BannedIp commit, so a new ban is enforced on the very next
      # connection rather than up to Denylist::TTL seconds (plus an ops
      # tick) later.
      def refresh_denylist
        @denylist.refresh!
      end

      # -- accept-side limits ------------------------------------------------
      #
      # Resolved per check through the guards' lambdas. The protocol
      # servers override these with settings-schema reads so an admin's
      # change applies to the next accept without a restart; the base
      # reads the legacy class constants, which doubles as the test seam
      # (a bespoke server subclass sets MAX_CONNECTIONS = 1 and so on).
      # Public because the host's ops UI reports the caps alongside the
      # live connection list.

      def max_connections = self.class::MAX_CONNECTIONS
      def max_connections_per_ip = self.class::MAX_CONNECTIONS_PER_IP
      def auth_lockout_failures = self.class::AUTH_LOCKOUT_FAILURES
      def auth_lockout_seconds = self.class::AUTH_LOCKOUT_SECONDS
      def conn_rate_limit = self.class::CONN_RATE_LIMIT
      def conn_rate_window = self.class::CONN_RATE_WINDOW

      # The split of the caps by a source's standing (Netserv::KnownSources,
      # ConnLimiter): the share of max_connections kept for trusted
      # sources, and the per-address cap for a source with no standing.
      # One pair of settings for every protocol.
      def conn_reserve_percent = Settings[:conn_reserve_percent]
      def max_connections_per_unknown_ip = Settings[:max_conn_per_unknown_ip]

      def reserved_connections
        max_connections * conn_reserve_percent / 100
      end

      private

      # The protocol servers' limit readers: a constant defined on the
      # concrete class at or below +anchor+ (the protocol server) wins -
      # the seam every bespoke test server uses - otherwise the fallback
      # block supplies the live settings value.
      def tunable(const_name, anchor)
        klass = self.class
        loop do
          return klass.const_get(const_name, false) if klass.const_defined?(const_name, false)
          break if klass == anchor

          klass = klass.superclass
        end
        yield
      end

      def ready_locked?
        !@stopping && @expected_listeners && @bound_listeners >= @expected_listeners
      end

      def stopping?
        @lifecycle.synchronize { @stopping }
      end

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      # -- session reaper ----------------------------------------------------
      #
      # One thread sweeping the registry for connections past their
      # absolute lifetime, and for connections on an implicit-TLS
      # listener that have no session yet although their handshake
      # allowance is long over. Closing the raw socket raises in the
      # session's blocked read and unwinds it through handle's ensure (the
      # same mechanism kick and shutdown use); no goodbye line is written,
      # for shutdown's reason - the session may be mid-TLS. Not started
      # when nothing configures a lifetime and nothing listens with
      # implicit TLS, which keeps a plaintext server without a lifetime
      # reaper-free.

      def start_session_reaper(specs)
        bounds = specs.map { |spec| spec.fetch(:session_lifetime) { self.class::SESSION_LIFETIME } }
        bounds += specs.select { |spec| spec[:tls] == :implicit }.map { |spec| handshake_allowance(spec) }
        bounds = bounds.select { |seconds| seconds&.positive? }
        return if bounds.empty?

        # Sweep often enough that no connection outlives its cap by more
        # than a fraction; the cv wait (not sleep) lets shutdown's
        # broadcast end the thread promptly.
        interval = (bounds.min / 4.0).clamp(0.05, 30)
        Thread.new do
          loop do
            @lifecycle.synchronize do
              @lifecycle_cv.wait(@lifecycle, interval) unless @stopping
            end
            break if stopping?

            reap_expired_sessions
          end
        end
      end

      def reap_expired_sessions
        now = monotonic
        victims = @lifecycle.synchronize do
          @sessions.filter_map do |socket, conn|
            age = now - conn.started_at
            lifetime = conn.spec.fetch(:session_lifetime) { self.class::SESSION_LIFETIME }
            if lifetime&.positive? && age > lifetime
              [ socket, conn, "session lifetime exceeded" ]
            elsif handshake_overdue?(conn, age)
              [ socket, conn, "TLS handshake never finished" ]
            end
          end
        end
        victims.each do |socket, conn, why|
          @store.log(:warn, "#{protocol_name} closing connection from #{conn.peer_ip}: #{why}")
          conn.ended_by ||= :reaper
          close_quietly(socket)
        end
      end

      def handshake_allowance(spec)
        spec[:handshake_timeout] || HANDSHAKE_TIMEOUT
      end

      # An implicit-TLS connection still without a session once its
      # tarpit, its handshake allowance and the margin have all passed.
      def handshake_overdue?(conn, age)
        return false unless conn.session.nil? && conn.spec[:tls] == :implicit

        age > (conn.tarpit || 0) + handshake_allowance(conn.spec) + self.class::HANDSHAKE_REAP_MARGIN
      end

      def record_auth_failure(ip)
        return unless @throttle.record(ip) == :locked

        @store.log(:warn, "#{protocol_name} locking out #{ip} for #{auth_lockout_seconds}s " \
                          "after #{auth_lockout_failures} failed authentication attempts")
        # The dashboard's locked-out table just grew a row; OpsSync's next
        # tick writes and announces it.
      end

      def accept_loop(spec, session_spec)
        server = spec[:tcp_server] || build_listener(spec[:host], spec[:port])
        @lifecycle.synchronize do
          @listener_sockets << server
          @bound_listeners += 1
          @lifecycle_cv.broadcast
        end
        starved = false
        loop do
          begin
            # Socket#accept returns [socket, Addrinfo] and destructures;
            # an injected TCPServer (tests) returns just the socket, so
            # addr is nil and peer_ip falls back to getpeername.
            socket, addr = server.accept
          rescue Errno::EMFILE, Errno::ENFILE, Errno::ENOBUFS, Errno::ENOMEM => e
            # Descriptor/memory exhaustion is transient - sessions ending
            # hand resources back - but letting it kill the accept thread
            # leaves the port bound and deaf until the Runtime monitor
            # notices. Back off briefly and keep accepting; one log line
            # per burst, not one per refused accept.
            @store.log(:error, "#{protocol_name} listener #{spec[:port]} cannot accept " \
                               "(#{e.class}) - retrying") unless starved
            starved = true
            sleep ACCEPT_BACKOFF
            next
          rescue Errno::ECONNABORTED, Errno::EPROTO, Errno::EINTR
            next # the peer was gone before accept(2) completed; nothing to serve
          end
          starved = false
          ip = peer_ip(socket, addr)
          # Admin-banned addresses (the Rails app's BannedIp) get a bare
          # close before any banner or limiter slot - a banned scanner
          # earns silence, not a banner. A snapshot read: no store call
          # and no lock on this thread (Denylist).
          if @denylist.banned?(ip)
            close_quietly(socket)
            next
          end
          tune_keepalive(socket)
          delay = @rate.delay(ip) # every attempt counts, even ones refused below
          if @throttle.locked?(ip)
            reject(socket, locked_line) # before acquire: locked IPs must not consume slots
          elsif @limiter.acquire(ip)
            spawn_session(socket, session_spec, ip, delay)
          else
            reject(socket, busy_line)
          end
        end
      rescue StandardError => e
        @store.log(:error, "#{protocol_name} listener #{spec[:port]} died: #{e.class}: #{e.message}") unless stopping?
      end

      def spawn_session(socket, session_spec, ip, delay)
        tarpit = delay&.positive? ? delay : nil
        conn = Conn.new(nil, nil, ip, session_spec, Time.now, monotonic, tarpit, @ops.next_connection_id)
        @lifecycle.synchronize { @sessions[socket] = conn }
        thread = Thread.new { handle(socket, session_spec, ip, delay) }
        # The session may already have finished and deregistered itself;
        # only record the thread while the registration is still live.
        @lifecycle.synchronize { @sessions[socket]&.thread = thread }
      rescue StandardError # ThreadError: out of threads; keep accepting
        @lifecycle.synchronize { @sessions.delete(socket) }
        @limiter.release(ip)
        close_quietly(socket)
      end

      # Runs on the connection's own thread. +raw+ stays the registry key
      # even after a TLS upgrade swaps the working socket.
      def handle(raw, spec, ip, delay)
        socket = raw
        # Tarpit (RateLimiter's verdict): served before the TLS handshake
        # and banner. The sleeping connection keeps holding its ConnLimiter
        # slot - that is the cost to the flooding peer.
        sleep(delay) if delay&.positive?
        ctx = @tls&.context
        if spec[:tls] == :implicit && ctx
          allowance = handshake_allowance(spec)
          socket.timeout = allowance if socket.respond_to?(:timeout=)
          socket = Tls.accept(socket, ctx, timeout: allowance)
        end
        session = session_class.new(socket, @store, spec, ctx)
        # Seed the accept-time address so session logs and policy checks
        # (SPF, DNSBL) don't re-derive it via getpeername.
        session.peer_ip = ip if ip && session.respond_to?(:peer_ip=)
        # Sessions that support it report failed AUTHs so the per-IP
        # throttle sees attempts across connections.
        if ip && session.respond_to?(:on_auth_failure=)
          session.on_auth_failure = -> { record_auth_failure(ip) }
        end
        # And re-read the throttle's verdict per attempt: the accept-side
        # locked_line check only guards NEW connections, so sessions already
        # open when the IP locks would otherwise keep their full
        # per-connection attempt budget (times MAX_CONNECTIONS_PER_IP).
        if ip && session.respond_to?(:auth_locked=)
          session.auth_locked = -> { @throttle.locked?(ip) }
        end
        @lifecycle.synchronize { @sessions[raw]&.session = session }
        session.run
      rescue OpenSSL::SSL::SSLError, IOError, SystemCallError
        nil # session logs its own protocol-level errors; this is connection debris
      ensure
        begin
          socket.close
        rescue StandardError
          nil
        end
        @limiter.release(ip)
        # Report before deregistering: shutdown's drain waits on @sessions
        # emptying, so the history row must be written while this session
        # still counts as live - otherwise stop_servers can return with the
        # insert still in flight.
        conn = @lifecycle.synchronize { @sessions[raw] }
        report_closed(conn)
        report_honeypot(conn)
        @lifecycle.synchronize do
          @sessions.delete(raw)
          @lifecycle_cv.broadcast
        end
      end

      # Hands the finished connection to the store's history log (the
      # Rails UI's closed-connections table), when the store keeps one -
      # the vendored memory stores don't, hence the respond_to? guard.
      # Runs on the dying connection thread after the limiter slot is
      # back; best-effort, so a history problem can never disturb a
      # teardown.
      def report_closed(conn)
        return unless conn && @store.respond_to?(:record_closed_connection)

        now = Time.now
        info = { protocol: protocol_name.downcase, ip: conn.peer_ip,
                 port: conn.spec[:port], role: conn.spec[:role],
                 connected_at: conn.connected_at, closed_at: now,
                 duration_seconds: now - conn.connected_at,
                 tarpit_seconds: conn.tarpit }
        info.merge!(conn.session.live_info) if conn.session
        # Sessions that capture transcripts (smtp_trace_capture) hand one
        # over here; the store persists it alongside the history row so
        # the /smtp page can link the two.
        if conn.session.respond_to?(:transcript_capture) && (capture = conn.session.transcript_capture)
          info.merge!(capture)
        end
        idle = idle_reason(conn)
        info[:idle] = idle if idle
        @store.record_closed_connection(info)
      rescue StandardError
        nil
      end

      # The shape of a connection that did no mail work, for the store's
      # idle accounting (the idle_auto_ban setting); nil for one that did,
      # and for one we ended ourselves - a kicked or shut-down session
      # never got the chance. The session classifies itself (idle_reason);
      # the one shape it cannot report is a failed implicit-TLS handshake,
      # which ends before a session exists. A missing session on a
      # plaintext listener is our own constructor failing, not the peer's
      # doing.
      #
      # The reaper is not "ourselves" in that sense: holding a connection
      # open until it is reaped is the behavior being counted. The session
      # cannot tell a reaped socket from a dropped one, so it is told
      # (reaped=, when it has the writer) before it is asked. It needs to
      # know because a session that tried something - an AUTH that was
      # never adjudicated, a MAIL FROM no recipient followed - is not idle
      # when the peer then leaves, and is when the peer sits on the slot
      # until a bound of ours ends it (the held_* reasons, see
      # docs/store_contract.md).
      def idle_reason(conn)
        return nil if conn.ended_by && conn.ended_by != :reaper
        return conn.spec[:tls] == :implicit ? "tls_handshake_failed" : nil if conn.session.nil?
        return nil unless conn.session.respond_to?(:idle_reason)

        conn.session.reaped = true if conn.ended_by == :reaper && conn.session.respond_to?(:reaped=)
        conn.session.idle_reason
      end

      # Flushes a triggered honeypot session's full transcript at teardown (the
      # ban and initial event already landed when it triggered mid-session).
      # No-ops for a session that never triggered. Best-effort like
      # report_closed - a honeypot problem can never disturb a teardown.
      def report_honeypot(conn)
        session = conn&.session
        session.finalize_honeypot if session.respond_to?(:finalize_honeypot)
      rescue StandardError
        nil
      end

      # The listener is a plain Socket rather than a TCPServer because
      # Socket#accept hands back the Addrinfo that accept(2) itself
      # captured. TCPServer#accept discards it, leaving only getpeername -
      # which raises ENOTCONN once a scanner's immediate RST lands, so
      # those connections used to show up with no IP at all.
      #
      # A "::" bind on a host (or container) whose IPv6 stack is disabled
      # fails with EADDRNOTAVAIL/EAFNOSUPPORT; rather than let the accept
      # loop die, fall back to IPv4-any with a warning so the same config
      # runs on every host - the dual-stack listener is then just an
      # IPv4 one until the host grows IPv6.
      def build_listener(host, port)
        addr = Addrinfo.tcp(host, port)
        bind_listener(addr)
      rescue Errno::EADDRNOTAVAIL, Errno::EAFNOSUPPORT => e
        raise unless addr&.ipv6? && addr.ip_address == "::"

        @store.log(:warn, "#{protocol_name} cannot bind #{host}:#{port} (#{e.class}: IPv6 unavailable) - " \
                          "listening on 0.0.0.0:#{port} instead")
        bind_listener(Addrinfo.tcp("0.0.0.0", port))
      end

      def bind_listener(addr)
        server = Socket.new(addr.afamily, :STREAM)
        server.setsockopt(:SOCKET, :REUSEADDR, true)
        # An IPv6 bind serves IPv4 too (v4-mapped addresses), so "::" is a
        # true dual-stack listener even where the platform defaults
        # IPV6_V6ONLY on. Best-effort: a platform without the option just
        # keeps its default.
        if addr.ipv6?
          begin
            server.setsockopt(:IPV6, :V6ONLY, false)
          rescue StandardError
            nil
          end
        end
        server.bind(addr)
        server.listen(Socket::SOMAXCONN)
        server
      rescue StandardError
        server&.close
        raise
      end

      # The peer address at accept time, threaded through to the release
      # path so both sides of the per-IP accounting use the same key.
      # Prefers the Addrinfo accept(2) reported (valid even for an
      # already-reset peer); the getpeername fallback covers injected
      # test listeners, where a vanished peer still yields nil (and nil
      # never matches a denylist entry). Canonicalized (v4-mapped peers
      # off a dual-stack socket become plain IPv4) so every per-IP
      # surface downstream sees the address the way its bans, SPF
      # records and DNSBL zones spell it.
      def peer_ip(socket, addr = nil)
        Netserv.canonical_ip((addr || socket.remote_address).ip_address)
      rescue StandardError
        nil
      end

      # TCP_KEEP* constants are platform-dependent (macOS has no
      # TCP_KEEPIDLE); missing ones just mean kernel-default timings.
      def tune_keepalive(socket)
        socket.setsockopt(:SOCKET, :KEEPALIVE, true)
        socket.setsockopt(:TCP, :KEEPIDLE, KEEPALIVE_IDLE) if Socket.const_defined?(:TCP_KEEPIDLE)
        socket.setsockopt(:TCP, :KEEPINTVL, KEEPALIVE_INTERVAL) if Socket.const_defined?(:TCP_KEEPINTVL)
        socket.setsockopt(:TCP, :KEEPCNT, KEEPALIVE_PROBES) if Socket.const_defined?(:TCP_KEEPCNT)
      rescue SystemCallError
        nil
      end

      def reject(socket, line)
        socket.write("#{line}\r\n")
        socket.close
      rescue StandardError
        nil
      end

      def close_quietly(socket)
        socket.close
      rescue StandardError
        nil
      end

      # Sent to connections from locked-out IPs; protocol subclasses may
      # override with a more specific message.
      def locked_line = busy_line
    end
  end
end
