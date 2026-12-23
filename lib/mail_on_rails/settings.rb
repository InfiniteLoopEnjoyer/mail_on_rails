# frozen_string_literal: true

require "ipaddr"
require "resolv"
require_relative "settings/definition"
require_relative "settings/dynamic_overrides"

module MailOnRails
  # The unified configuration surface: one declarative schema for every
  # tunable the mail servers and their Rails-side models read, layered as
  #
  #   gem default  <  ENV (legacy variable names)  <  initializer  <  DB
  #
  # The DB tier applies only to scope: :dynamic settings - the ones a
  # running listener can honor without a restart (toggles, limits,
  # timeouts, service addresses). scope: :static settings (ports, bind
  # addresses, TLS material, secrets) are fixed at boot from ENV or the
  # initializer; Setting.write refuses them, so the admin UI cannot create
  # dead rows.
  #
  # Reads:
  #   Settings[:smtp_max_conn]      # full precedence (the normal call)
  #   Settings.static(:smtp_port)   # boot tiers only (initializer/ENV/default)
  #
  # Host wiring:
  #   config.mail_on_rails.setting_overrides = { smtp_max_conn: 200 }  # initializer tier
  #   Settings.store = -> { Setting.override_rows }                    # DB tier (the engine does this)
  #
  # Stdlib-only and Zeitwerk-ignored like the rest of the protocol tree:
  # the servers read these on accept/session paths in processes that may
  # have no Rails at all, in which case the DB tier is simply absent and
  # reads resolve from ENV exactly as before the schema existed.
  module Settings
    @definitions = {}
    @overrides = {}
    @dynamic = DynamicOverrides.new

    class << self
      # Declares one setting. Used only by the schema below.
      def setting(name, **options)
        @definitions[name] = Definition.new(name: name, **options)
      end

      def definitions = @definitions.values
      def lookup(name) = @definitions[name]

      def definition(name)
        @definitions.fetch(name) { raise ArgumentError, "unknown setting #{name.inspect}" }
      end

      # The effective value: DB override first for dynamic settings, then
      # the boot tiers. The DB snapshot is a frozen in-memory hash (see
      # DynamicOverrides), so this is safe on accept paths.
      def [](name)
        defn = definition(name)
        if defn.dynamic?
          @dynamic.snapshot.fetch(name) { static_value(defn) }
        else
          static_value(defn)
        end
      end

      # The boot-tier value only (initializer, then ENV, then default) -
      # for consumers that must ignore DB overrides, like fallbacks that
      # run when the database is unreachable.
      def static(name)
        static_value(definition(name))
      end

      # Which tier supplies the effective value - the settings UI shows
      # this ("overridden here" vs "from ENV") and check reports it.
      def provenance(name)
        defn = definition(name)
        return :db if defn.dynamic? && @dynamic.snapshot.key?(name)
        return :initializer if @overrides.key?(name)
        return :env if defn.env && ENV.key?(defn.env)

        :default
      end

      # The initializer tier, validated eagerly so a typo fails the boot
      # with the setting's name rather than misbehaving quietly at runtime.
      def overrides=(hash)
        validated = {}
        (hash || {}).each do |name, value|
          validated[name.to_sym] = definition(name.to_sym).coerce(value)
        end
        @overrides = validated
      end

      # DB-tier source: a callable returning Hash[key => raw string], or
      # nil to detach. Wired by the engine; tests inject fakes.
      def store=(callable)
        @dynamic.store = callable
      end

      # Reloads the DB tier now, bypassing its poll interval - called from
      # Setting's after_commit so an admin's change applies immediately.
      def refresh!
        @dynamic.refresh!
      end

      # The DB tier's TTL pull, for a background thread to own (each
      # listener's Netserv::OpsSync tick calls it) so that no accept or
      # session thread ever performs the store read inline. No-op without
      # a store.
      def poll!
        @dynamic.poll!
      end

      # How long the DB snapshot is trusted between pulls. Test seam: app
      # suites run transactionally, where after_commit (the push half)
      # never fires - a 0 TTL makes every read see the current rows.
      def cache_ttl=(seconds)
        @dynamic.ttl = seconds
      end

      # Parses every declared ENV variable, raising Netserv::Config::Error
      # on the first bad one. The daemons call this at start so a typo
      # fails the boot (as the old load-time constants did) instead of
      # surfacing per connection.
      def validate_env!
        @definitions.each_value(&:env_value)
        true
      rescue ArgumentError, TypeError => e
        # A string or address that fails its setting's rule (integers
        # already raise Config::Error): one error class for the boot.
        raise Netserv::Config::Error, e.message
      end

      # Test helper: back to pure defaults + ENV.
      def reset!
        @overrides = {}
        @dynamic = DynamicOverrides.new
      end

      private

      def static_value(definition)
        return @overrides[definition.name] if @overrides.key?(definition.name)

        definition.env_value
      end
    end

    # ------------------------------------------------------------------
    # Schema. ENV names are the historical ones - deployments configured
    # through the environment behave identically. Defaults are the
    # enforcing posture (verified outbound TLS, DMARC enforcement,
    # MTA-STS enforce, rspamd fail-closed): a fresh deploy is hardened
    # out of the box, and a deployment soaking toward that posture
    # weakens the relevant knob explicitly (Settings::Check keeps
    # reminding until the override is removed).
    # ------------------------------------------------------------------

    HELO_HOSTNAME_PATTERN = /\A(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\z/
    VALID_HOSTNAME = lambda do |value|
      if value.length > 255 || !value.match?(HELO_HOSTNAME_PATTERN)
        raise ArgumentError, "must be a hostname like mail.example.com"
      end
    end
    BLANK_TO_NIL = ->(value) { v = value.strip; v.empty? ? nil : v }

    # Scanner addresses are admin-tunable at runtime, so their shape is
    # bounded here: a settings-UI lever must not become an SSRF hop to
    # link-local/metadata space or an arbitrary URL. Loopback and private
    # hosts stay allowed - that is the normal deployment. Hostnames are
    # resolved and held to the same bar as literals: metadata.internal or
    # an attacker-controlled name pointing at 169.254.169.254 must fail
    # exactly like the literal would. A name that does not resolve passes
    # - accessories may be down (or their DNS absent) when a value is
    # written, and an unresolvable host cannot be scanned anyway; the
    # residual is a post-validation rebinding, which needs connect-time
    # pinning this admin-only gate does not attempt.
    #
    # The refused space is Netserv::NON_ROUTABLE minus the ranges an
    # accessory legitimately lives in (loopback, RFC 1918, ULA, docker
    # bridges): the unspecified addresses, link-local, CGNAT (Alibaba's
    # metadata service sits at 100.100.100.200), NAT64 and 6to4 (which
    # embed an IPv4 target), multicast, and the one ULA address that is a
    # metadata endpoint (AWS IMDSv6, fd00:ec2::254). v4-mapped spellings
    # are unmapped first, so ::ffff:169.254.169.254 fails like the literal.
    SCANNER_FORBIDDEN = [
      "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/3",
      "::/128", "64:ff9b::/96", "100::/64", "2002::/16", "fd00:ec2::254/128",
      "fe80::/10", "ff00::/8"
    ].map { |cidr| IPAddr.new(cidr) }.freeze
    # Accessory hostnames are container names as often as DNS names
    # (Kamal calls them <service>-<accessory>, and a service is commonly
    # snake_case), so labels may carry an underscore here - unlike a HELO
    # name, which goes on the wire to strangers.
    SCANNER_HOSTNAME_PATTERN = /\A(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*\z/
    # +resolve+ false skips the hostname lookup (see the *_ENV rules
    # below): a literal address is still held to the forbidden ranges and
    # a name to its shape.
    SCANNER_HOST = lambda do |host, resolve: true|
      raise ArgumentError, "must include a host" if host.empty?

      begin
        addresses = [ IPAddr.new(host) ]
      rescue IPAddr::InvalidAddressError
        unless host.length <= 255 && host.downcase.match?(SCANNER_HOSTNAME_PATTERN)
          raise ArgumentError, "must be a hostname or IP address"
        end
        addresses = resolve ? Resolv.getaddresses(host) : []
        addresses = addresses.filter_map do |address|
          IPAddr.new(address)
        rescue IPAddr::InvalidAddressError
          nil
        end
      end
      forbidden = addresses.any? do |address|
        address = address.native if address.ipv4_mapped?
        SCANNER_FORBIDDEN.any? { |net| net.include?(address) }
      end
      if forbidden
        raise ArgumentError, "must not point at link-local/metadata/unspecified address space"
      end
    end
    SCANNER_PORT = lambda do |port|
      unless port.match?(/\A\d{1,5}\z/) && (1..65_535).cover?(port.to_i)
        raise ArgumentError, "port must be 1-65535"
      end
    end
    VALID_CLAMAV_ADDR = lambda do |value, resolve: true|
      next if value.nil? || value.empty?

      host, port = value.split(":", 2)
      SCANNER_HOST.call(host.to_s, resolve: resolve)
      SCANNER_PORT.call(port) if port
    end
    VALID_RSPAMD_ADDR = lambda do |value, resolve: true|
      next if value.nil? || value.empty?

      hostport = value
      if value.include?("://")
        scheme, _, rest = value.partition("://")
        unless %w[http https].include?(scheme.downcase)
          raise ArgumentError, "scheme must be http or https"
        end
        hostport = rest.split("/", 2).first.to_s
      end
      host, port = hostport.split(":", 2)
      SCANNER_HOST.call(host.to_s, resolve: resolve)
      SCANNER_PORT.call(port) if port
    end
    # The same rules for a value that arrives through the environment,
    # minus the one step that needs the network: an ENV value is judged at
    # boot and on session paths, where a resolver that is slow or not up
    # yet must neither stall the listener nor decide whether it starts.
    # Everything checkable offline still is - shape, scheme, port, and a
    # literal address against the forbidden ranges. The lookup stays with
    # the tier it was written for, the settings UI, where a name is typed
    # into a running system by whoever holds an admin session.
    VALID_CLAMAV_ADDR_ENV = ->(value) { VALID_CLAMAV_ADDR.call(value, resolve: false) }
    VALID_RSPAMD_ADDR_ENV = ->(value) { VALID_RSPAMD_ADDR.call(value, resolve: false) }

    # Lists of addresses and CIDR ranges (the login allowlist, the
    # honeypot allowlist): an entry that does not parse is refused in
    # every tier. The readers skip such an entry, so accepting one would
    # leave the list silently shorter than what was typed - for an
    # allowlist that is either "everyone is refused" or "nothing is
    # exempt", and the page would show neither.
    VALID_NETWORKS = lambda do |value|
      value.each do |cidr|
        IPAddr.new(cidr)
      rescue IPAddr::Error
        raise ArgumentError, "must be IP addresses or CIDR ranges, got #{cidr}"
      end
    end

    # -- SMTP limits ----------------------------------------------------
    #
    # The per-IP caps, lockouts, rates, the send quota and the session
    # lifetimes carry min: 1: each is the bound on a connection flood or a
    # stolen mailbox password, and the guards behind them treat 0 as
    # "off", so a zero written from the settings UI (or a soak override
    # left in place) would silently uncap abuse. Per-IP here means the
    # address for IPv4 and the /64 for IPv6 (Netserv.throttle_key).
    setting :smtp_max_conn, type: :integer, default: 100, min: 1, env: "SMTP_MAX_CONN",
            scope: :dynamic, category: :smtp_limits,
            desc: "Process-wide concurrent SMTP connection cap"
    setting :smtp_max_conn_per_ip, type: :integer, default: 10, min: 1, env: "SMTP_MAX_CONN_PER_IP",
            scope: :dynamic, category: :smtp_limits,
            desc: "Concurrent SMTP connections allowed per peer IP (IPv6: per /64)"
    # The per-IP caps are blind to one stolen password worked from many
    # addresses; these bound the identity instead (Netserv::AccountLimiter,
    # per process). A refusal over the cap is a temporary one and never
    # counts as an authentication failure.
    setting :smtp_max_sessions_per_account, type: :integer, default: 16, min: 1,
            env: "SMTP_MAX_SESSIONS_PER_ACCOUNT", scope: :dynamic, category: :smtp_limits,
            desc: "Concurrent authenticated submission sessions one account may hold per listener process; " \
                  "a login over the cap is refused 454 (temporary) and the slot frees when the session ends"
    setting :smtp_auth_lockout_failures, type: :integer, default: 10, min: 1, env: "SMTP_AUTH_LOCKOUT_FAILURES",
            scope: :dynamic, category: :smtp_limits,
            desc: "Failed AUTHs before an IP (IPv6: a /64) is locked out"
    setting :smtp_auth_lockout_seconds, type: :integer, default: 900, min: 1, env: "SMTP_AUTH_LOCKOUT_SECONDS",
            scope: :dynamic, category: :smtp_limits,
            desc: "How long an SMTP auth lockout lasts"
    setting :smtp_conn_rate, type: :integer, default: 60, min: 1, env: "SMTP_CONN_RATE",
            scope: :dynamic, category: :smtp_limits,
            desc: "SMTP connections per IP (IPv6: per /64) per window before tarpitting"
    setting :smtp_conn_rate_window, type: :integer, default: 60, min: 1, env: "SMTP_CONN_RATE_WINDOW",
            scope: :dynamic, category: :smtp_limits,
            desc: "Window for the SMTP connection rate, seconds"
    setting :smtp_send_quota, type: :integer, default: 200, min: 1, env: "SMTP_SEND_QUOTA",
            scope: :dynamic, category: :smtp_limits,
            desc: "Recipients an authenticated account may send per window, across every listener " \
                  "and the web composer (durable when the database is reachable)"
    setting :smtp_send_quota_window, type: :integer, default: 3600, min: 1, env: "SMTP_SEND_QUOTA_WINDOW",
            scope: :dynamic, category: :smtp_limits,
            desc: "Window for the send quota, seconds"
    setting :smtp_trace, type: :boolean, default: false, env: "SMTP_TRACE",
            scope: :dynamic, category: :smtp_limits,
            desc: "Log full SMTP protocol traces (new connections)"
    setting :smtp_trace_capture, type: :boolean, default: false, env: "SMTP_TRACE_CAPTURE",
            scope: :dynamic, category: :smtp_limits,
            desc: "Store per-session transcripts of abnormally ended SMTP connections for the /smtp page " \
                  "(new connections; command/reply dialogue only - no message bodies, credentials redacted)"
    setting :smtp_smtputf8, type: :boolean, default: true, env: "SMTP_SMTPUTF8",
            scope: :dynamic, category: :smtp_limits,
            desc: "Offer SMTPUTF8 (RFC 6531): accept internationalized (UTF-8) envelope addresses and " \
                  "relay them to next hops that advertise support; delivery to a hop without it bounces " \
                  "5.6.7 rather than downgrading (set 0 to refuse non-ASCII envelopes as before)"
    setting :smtp_session_seconds, type: :integer, default: 3600, min: 1, env: "SMTP_SESSION_SECONDS",
            scope: :static, category: :smtp_limits,
            desc: "Absolute SMTP session lifetime, seconds (boot-only)"

    # -- IMAP limits ----------------------------------------------------
    setting :imap_max_conn, type: :integer, default: 100, min: 1, env: "MAIL_ON_RAILS_IMAP_MAX_CONN",
            scope: :dynamic, category: :imap_limits,
            desc: "Process-wide concurrent IMAP connection cap"
    setting :imap_max_conn_per_ip, type: :integer, default: 10, min: 1, env: "MAIL_ON_RAILS_IMAP_MAX_CONN_PER_IP",
            scope: :dynamic, category: :imap_limits,
            desc: "Concurrent IMAP connections allowed per peer IP (IPv6: per /64)"
    # Sized for a person, not a script: iOS opens ~5 connections per folder
    # refresh and a desktop client caches ~5 more, times a few devices.
    setting :imap_max_sessions_per_account, type: :integer, default: 32, min: 1,
            env: "MAIL_ON_RAILS_IMAP_MAX_SESSIONS_PER_ACCOUNT", scope: :dynamic, category: :imap_limits,
            desc: "Concurrent authenticated IMAP sessions one account may hold per listener process; a login " \
                  "over the cap is refused NO [LIMIT] (the client retries, no password re-prompt) and the slot " \
                  "frees when the session ends"
    setting :imap_auth_lockout_failures, type: :integer, default: 10, min: 1, env: "MAIL_ON_RAILS_IMAP_AUTH_LOCKOUT_FAILURES",
            scope: :dynamic, category: :imap_limits,
            desc: "Failed logins before an IP (IPv6: a /64) is locked out"
    setting :imap_auth_lockout_seconds, type: :integer, default: 900, min: 1, env: "MAIL_ON_RAILS_IMAP_AUTH_LOCKOUT_SECONDS",
            scope: :dynamic, category: :imap_limits,
            desc: "How long an IMAP auth lockout lasts"
    setting :imap_conn_rate, type: :integer, default: 60, min: 1, env: "MAIL_ON_RAILS_IMAP_CONN_RATE",
            scope: :dynamic, category: :imap_limits,
            desc: "IMAP connections per IP (IPv6: per /64) per window before tarpitting"
    setting :imap_conn_rate_window, type: :integer, default: 60, min: 1, env: "MAIL_ON_RAILS_IMAP_CONN_RATE_WINDOW",
            scope: :dynamic, category: :imap_limits,
            desc: "Window for the IMAP connection rate, seconds"
    setting :imap_idle_poll, type: :integer, default: 30, min: 1, env: "MAIL_ON_RAILS_IMAP_IDLE_POLL",
            scope: :dynamic, category: :imap_limits,
            desc: "How often an idling IMAP session re-checks the store, seconds"
    setting :imap_trace, type: :boolean, default: false, env: "MAIL_ON_RAILS_IMAP_TRACE",
            scope: :dynamic, category: :imap_limits,
            desc: "Log full IMAP protocol traces (new connections)"
    setting :imap_trace_capture, type: :boolean, default: false, env: "MAIL_ON_RAILS_IMAP_TRACE_CAPTURE",
            scope: :dynamic, category: :imap_limits,
            desc: "Store per-session transcripts of abnormally ended IMAP connections for the /imap page " \
                  "(new connections; command/reply dialogue only - no literals, credentials redacted)"
    setting :imap_max_line, type: :integer, default: 65_536, min: 1024, env: "MAIL_ON_RAILS_IMAP_MAX_LINE",
            scope: :static, category: :imap_limits,
            desc: "Cap on a single IMAP command line, bytes (boot-only)"
    setting :imap_session_seconds, type: :integer, default: 86_400, min: 1, env: "MAIL_ON_RAILS_IMAP_SESSION_SECONDS",
            scope: :static, category: :imap_limits,
            desc: "Absolute IMAP session lifetime, seconds (default 24h - clients reconnect transparently, and a hijacked TCP session must not outlive the process; boot-only)"
    setting :imap_append_fail_closed, type: :boolean, default: true, env: "MAIL_ON_RAILS_IMAP_APPEND_FAIL_CLOSED",
            scope: :dynamic, category: :imap_limits,
            desc: "Refuse IMAP APPEND (and the web-UI import that mirrors it) when the virus scanner is unreachable, " \
                  "instead of storing the message flagged unscanned (default on, mirroring the SMTP edge's 451; " \
                  "set 0 to keep mail clients working through a scanner outage)"

    # -- Inbound filtering ---------------------------------------------
    setting :smtp_sender_auth, type: :boolean, default: true, env: "SMTP_SENDER_AUTH",
            scope: :dynamic, category: :filtering,
            desc: "Verify SPF/DKIM/DMARC on unauthenticated inbound mail"
    setting :smtp_dmarc_enforce, type: :boolean, default: true, env: "SMTP_DMARC_ENFORCE",
            scope: :dynamic, category: :filtering,
            desc: "Reject at SMTP time when DMARC p=reject fails (default on; set 0 to log-only while soaking)"
    setting :smtp_sender_auth_fail_closed, type: :boolean, default: true, env: "SMTP_SENDER_AUTH_FAIL_CLOSED",
            scope: :dynamic, category: :filtering,
            desc: "Tempfail (451) unauthenticated inbound mail when DMARC evaluation hits a transient DNS error " \
                  "while enforcement is on, instead of accepting with a temperror stamp - a DNS outage must not " \
                  "become a spoofing window (default on; set 0 to accept-and-stamp through DNS outages)"
    setting :smtp_arc_trusted_sealers, type: :list, default: [], env: "SMTP_ARC_TRUSTED_SEALERS",
            scope: :dynamic, category: :filtering,
            desc: "ARC sealer domains (RFC 8617) whose intact arc=pass chain overrides a DMARC p=reject " \
                  "verdict - the mailing-list/forwarder allowlist; empty disables the override. The sealer's " \
                  "own ARC-Authentication-Results must record dmarc=pass for the From domain"
    setting :smtp_rbl_zones, type: :list, default: [], env: "SMTP_RBLS",
            scope: :dynamic, category: :filtering,
            desc: "DNSBL zones checked for unauthenticated senders (empty disables)"
    setting :smtp_rbl_cache_ttl, type: :integer, default: 600, min: 1, env: "SMTP_RBL_CACHE_TTL",
            scope: :dynamic, category: :filtering,
            desc: "DNSBL verdict cache lifetime, seconds"
    setting :smtp_clamav_addr, type: :addr, default: "", env: "SMTP_CLAMAV_ADDR",
            scope: :dynamic, category: :filtering, validate: VALID_CLAMAV_ADDR, validate_env: VALID_CLAMAV_ADDR_ENV,
            desc: "clamd address (host:port) for virus scanning (empty disables)"
    setting :smtp_clamav_timeout, type: :integer, default: 10, min: 1, env: "SMTP_CLAMAV_TIMEOUT",
            scope: :dynamic, category: :filtering,
            desc: "clamd scan timeout, seconds"
    setting :smtp_clamav_optional, type: :boolean, default: false, env: "SMTP_CLAMAV_OPTIONAL",
            scope: :static, category: :filtering,
            desc: "Allow the mail servers to boot in production with no clamd address - an explicit opt-out of " \
                  "virus scanning; without it an empty SMTP_CLAMAV_ADDR fails the production boot (boot-only)"
    setting :smtp_rspamd_addr, type: :addr, default: "", env: "SMTP_RSPAMD_ADDR",
            scope: :dynamic, category: :filtering, validate: VALID_RSPAMD_ADDR, validate_env: VALID_RSPAMD_ADDR_ENV,
            desc: "rspamd worker address (host:port) for spam analysis (empty disables)"
    setting :smtp_rspamd_controller_addr, type: :addr, default: "", env: "SMTP_RSPAMD_CONTROLLER_ADDR",
            scope: :dynamic, category: :filtering, validate: VALID_RSPAMD_ADDR, validate_env: VALID_RSPAMD_ADDR_ENV,
            desc: "rspamd controller address (host:port, usually port 11334) for Bayes learning when a message " \
                  "is filed into or out of Junk; needs smtp_rspamd_password (empty disables learning)"
    setting :smtp_rspamd_timeout, type: :integer, default: 10, min: 1, env: "SMTP_RSPAMD_TIMEOUT",
            scope: :dynamic, category: :filtering,
            desc: "rspamd HTTP timeout, seconds"
    setting :smtp_rspamd_password, type: :string, default: "", env: "SMTP_RSPAMD_PASSWORD",
            scope: :static, category: :filtering, secret: true,
            desc: "rspamd controller password (boot-only)"
    setting :smtp_rspamd_fail_closed, type: :boolean, default: true, env: "SMTP_RSPAMD_FAIL_CLOSED",
            scope: :dynamic, category: :filtering,
            desc: "Reject authenticated submission when rspamd is unreachable, instead of accepting unscored (inbound always fails open; default on, set 0 to fail open)"
    setting :smtp_from_alignment, type: :boolean, default: true, env: "SMTP_FROM_ALIGNMENT",
            scope: :dynamic, category: :filtering,
            desc: "Require authenticated submissions' visible From: (and Sender:, if present) to be the " \
                  "authenticated account or one of its aliases, and require a From header at all - RFC 6409 " \
                  "MSA authorization; failures are refused 550 (set 0 to accept arbitrary From headers as before)"
    setting :smtp_rspamd_greylist, type: :boolean, default: true, env: "SMTP_RSPAMD_GREYLIST",
            scope: :dynamic, category: :filtering,
            desc: "Honor rspamd's greylist verdict with a 451 deferral at submission time, instead of accepting " \
                  "(a conformant client retries and passes once rspamd's greylist window elapses; set 0 to accept)"
    setting :smtp_fcrdns, type: :boolean, default: true, env: "SMTP_FCRDNS",
            scope: :dynamic, category: :filtering,
            desc: "Resolve the connecting client's PTR and forward-confirm it (FCrDNS), and check the HELO name " \
                  "resolves to the peer - recorded in the Received header and logged, never a rejection by itself"
    setting :smtp_dmarc_reports, type: :boolean, default: true, env: "SMTP_DMARC_REPORTS",
            scope: :dynamic, category: :filtering,
            desc: "Record per-message DMARC evaluations and send daily RFC 7489 aggregate reports to the rua= " \
                  "addresses of domains whose mail this server receives (SendDmarcReportsJob)"
    setting :bimi, type: :boolean, default: true, env: "MAIL_ON_RAILS_BIMI",
            scope: :dynamic, category: :filtering,
            desc: "Look up and display BIMI brand logos (self-asserted accepted) for inbound senders whose " \
                  "mail passed DMARC under an enforcing policy; logos are fetched once per domain per day, " \
                  "strictly sanitized, and cached (BimiIndicator)"
    # Only these reporters are trusted to trigger automated ingestion of a
    # report delivered to fbl@ / dmarc@ / tls-rpt@ - i.e. to create
    # complaint suppressions or feed the DMARC/TLS-RPT stats. Anyone can
    # mail a well-formed fake report from a DMARC-passing domain; without a
    # reporter allowlist a forged ARF could suppress outbound to a chosen
    # address (audit H1). A report from a sender not listed here is still
    # delivered to the mailbox for inspection - only the automated action
    # is skipped.
    #
    # An entry with a local part ("staff@hotmail.com") trusts that one
    # From: address; an entry without one trusts the domain and everything
    # below it ("google.com" also trusts "bounces.google.com"). A domain
    # entry is only safe where nobody outside the provider can send from
    # the domain: the default once listed outlook.com, hotmail.com,
    # yahoo.com, comcast.net, fastmail.com and mail.ru whole, which
    # trusted anyone with a free mailbox at any of them, since ordinary
    # mail from there passes DMARC as well (audit 2026-12-22 M3). The
    # default now names the reporting hosts and addresses instead:
    # Google's and Microsoft's corporate domains (aggregate and TLS
    # reports), Microsoft's JMRP sender, Yahoo's DMARC and complaint
    # feedback hosts, Mail.ru's corporate domain. An empty list trusts no
    # reporter (ingests nothing). Bounce and unsubscribe processing are
    # authenticated by a signed VERP return-path / token instead and are
    # not gated here.
    setting :report_reporter_allowlist, type: :list,
            default: %w[google.com microsoft.com staff@hotmail.com dmarc.yahoo.com
                        arf.mail.yahoo.com corp.mail.ru],
            env: "MAIL_ON_RAILS_REPORT_REPORTER_ALLOWLIST",
            scope: :dynamic, category: :reporting,
            desc: "Reporters trusted to trigger fbl@/dmarc@/tls-rpt@ report ingestion. An entry is an exact " \
                  "From: address (local@domain) or a domain (which also trusts its subdomains); never list a " \
                  "mailbox provider's consumer domain whole - name the reporter's address. Empty trusts none. " \
                  "The report itself must also pass DMARC. Reports from anyone else are still delivered to " \
                  "the mailbox; only the automated action is skipped"
    setting :mailroom_dmarc_enforce, type: :string, default: "enforce", env: "MAILROOM_DMARC_ENFORCE",
            scope: :dynamic, category: :filtering,
            validate: lambda { |value|
              unless %w[log enforce off 0 1].include?(value)
                raise ArgumentError, "must be one of log/enforce/off"
              end
            },
            desc: "File DMARC p=reject failures into Junk: log, enforce, or off"
    setting :mailroom_require_seal, type: :boolean, default: true, env: "MAILROOM_REQUIRE_SEAL",
            scope: :dynamic, category: :filtering,
            desc: "Drop inbound email whose trusted routing/auth headers lack a valid internal seal"
    setting :mailroom_seal_max_age, type: :integer, default: 21_600, min: 60, env: "MAILROOM_SEAL_MAX_AGE",
            scope: :dynamic, category: :filtering,
            desc: "How long an ingress seal stays valid, seconds - the replay window for a captured sealed " \
                  "message, and the routing-job backlog the mailroom will still accept (default 6h; raise it " \
                  "during backlog recovery instead of disabling MAILROOM_REQUIRE_SEAL)"

    # -- Outbound delivery ---------------------------------------------
    setting :outbound_limit, type: :integer, default: 1000, min: 1, env: "MAIL_ON_RAILS_OUTBOUND_LIMIT",
            scope: :dynamic, category: :outbound,
            desc: "Cap on the outbound QUEUE DEPTH: a submission that would push pending deliveries past " \
                  "this is refused 452 (insufficient storage). Drain speed is a separate, deliberately " \
                  "fixed pace: 50 rows per 15-second run, further paced per destination domain by " \
                  "smtp_outbound_domain_batch"
    setting :smtp_outbound_domain_batch, type: :integer, default: 10, min: 0,
            env: "SMTP_OUTBOUND_DOMAIN_BATCH", scope: :dynamic, category: :outbound,
            desc: "Deliveries attempted per destination domain per queue run - large ISPs rate-limit by source " \
                  "IP, so a burst to one domain is paced across runs instead of hammered at once; a transient " \
                  "failure also skips the domain's remaining messages for that run (0 disables both)"
    setting :smtp_list_unsubscribe, type: :boolean, default: true,
            env: "SMTP_LIST_UNSUBSCRIBE", scope: :dynamic, category: :outbound,
            desc: "Inject List-Unsubscribe and RFC 8058 one-click List-Unsubscribe-Post headers into outbound " \
                  "list mail (messages carrying a List-ID header) from hosted domains, before DKIM signing - " \
                  "the Gmail/Yahoo bulk-sender mandate (0 disables)"
    setting :smtp_verp, type: :boolean, default: true, env: "SMTP_VERP",
            scope: :dynamic, category: :outbound,
            desc: "VERP for outbound list mail (messages carrying List-ID from a hosted domain) and for the " \
                  "DMARC/TLS-RPT aggregate reports sent from dmarc@/tls-rpt@: the envelope sender becomes a " \
                  "signed per-message bounce+ address at the sender's domain, so asynchronous bounces attribute " \
                  "themselves - hard (5.x.x) DSNs coming back suppress that sender's future mail to the dead " \
                  "address (IngestBounceJob; report addresses are retried after a 30-day cooldown). Personal " \
                  "mail keeps its normal return path"
    setting :dkim_rotation_days, type: :integer, default: 0, min: 0, env: "MAIL_ON_RAILS_DKIM_ROTATION_DAYS",
            scope: :dynamic, category: :outbound,
            desc: "Rotate each hosted domain's DKIM key automatically once its selector is this many days old " \
                  "(RotateDkimKeysJob: stage new key, publish via Cloudflare, promote once DNS shows it, revoke " \
                  "the old selector after a grace week). 0 (default) leaves rotation manual - stage from the " \
                  "domain page; the job still promotes staged keys and revokes retired ones"
    setting :smtp_dkim_required, type: :boolean, default: true, env: "SMTP_DKIM_REQUIRED",
            scope: :dynamic, category: :outbound,
            desc: "Defer outbound mail from a hosted domain when DKIM signing fails, instead of sending it " \
                  "unsigned (default on - the queue retries with backoff and bounces on exhaustion; domains " \
                  "with no Domain record are never held to this; set 0 to send unsigned on signing failure)"
    setting :smtp_delay_warning_seconds, type: :integer, default: 14_400, min: 0,
            env: "SMTP_DELAY_WARNING_SECONDS", scope: :dynamic, category: :outbound,
            desc: "Send the author a delayed-delivery DSN once an outbound message has been queued this " \
                  "long, seconds (once per message; 0 disables; default 4h)"
    setting :mta_sts, type: :boolean, default: true, env: "MAIL_ON_RAILS_MTA_STS",
            scope: :dynamic, category: :outbound,
            desc: "Honor recipient MTA-STS policies when delivering"
    setting :dane, type: :boolean, default: true, env: "MAIL_ON_RAILS_DANE",
            scope: :dynamic, category: :outbound,
            desc: "Honor recipient DANE/TLSA records when delivering"
    setting :mta_sts_max_age, type: :integer, default: nil, min: 3600, max: 31_557_600,
            env: "MAIL_ON_RAILS_MTA_STS_MAX_AGE", scope: :dynamic, category: :outbound,
            desc: "Published MTA-STS policy max_age, seconds (blank: mode-based default)"
    setting :mta_sts_mode, type: :string, default: "enforce", env: "MAIL_ON_RAILS_MTA_STS_MODE",
            scope: :static, category: :outbound,
            validate: lambda { |value|
              unless %w[testing enforce none].include?(value)
                raise ArgumentError, "must be one of testing/enforce/none"
              end
            },
            desc: "Published MTA-STS policy mode (boot-only)"
    setting :dkim_selector, type: :string, default: "rail", env: "MAIL_ON_RAILS_DKIM_SELECTOR",
            scope: :static, category: :outbound,
            desc: "DKIM selector for signing and published DNS (boot-only)"
    setting :smarthost, type: :addr, default: nil, env: "MAIL_ON_RAILS_SMARTHOST",
            scope: :static, category: :outbound,
            desc: "Relay all outbound mail through host[:port] instead of direct MX (boot-only)"
    setting :smarthost_user, type: :string, default: nil, env: "MAIL_ON_RAILS_SMARTHOST_USER",
            scope: :static, category: :outbound, secret: true,
            desc: "Smarthost AUTH user (boot-only)"
    setting :smarthost_password, type: :string, default: nil, env: "MAIL_ON_RAILS_SMARTHOST_PASSWORD",
            scope: :static, category: :outbound, secret: true,
            desc: "Smarthost AUTH password (boot-only)"
    setting :smarthost_tls, type: :string, default: "opportunistic", env: "MAIL_ON_RAILS_SMARTHOST_TLS",
            scope: :static, category: :outbound,
            validate: lambda { |value|
              unless %w[opportunistic starttls smtps].include?(value)
                raise ArgumentError, "must be one of opportunistic/starttls/smtps"
              end
            },
            desc: "Smarthost transport security: opportunistic, starttls (required+verified), or smtps (boot-only)"
    setting :smtp_outbound_require_verified_tls, type: :boolean, default: true, env: "SMTP_OUTBOUND_REQUIRE_VERIFIED_TLS",
            scope: :dynamic, category: :outbound,
            desc: "Require verified STARTTLS for all direct outbound delivery, not just DANE/MTA-STS hosts (default on; set 0 for opportunistic delivery while TLS-RPT soaks)"
    setting :dns_nameservers, type: :list, default: [], env: "MAIL_ON_RAILS_DNS_NAMESERVERS",
            scope: :static, category: :outbound,
            desc: "Nameservers the mail DNS client queries instead of /etc/resolv.conf. DNSSEC for DANE " \
                  "is validated in-process against the IANA root trust anchor, so no nameserver needs to " \
                  "be trusted - Docker's embedded stub works fine (boot-only)"
    setting :dns_fallback_nameservers, type: :list, default: [ "8.8.8.8", "1.1.1.1" ],
            env: "MAIL_ON_RAILS_DNS_FALLBACK_NAMESERVERS",
            scope: :static, category: :outbound,
            desc: "Public resolvers tried for DNSSEC queries only after every dns_nameservers upstream " \
                  "fails - some local stubs cannot serve large answers like the root DNSKEY RRset. " \
                  "Validation stays in-process, so these need no trust; set empty to never query " \
                  "third parties (boot-only)"

    # -- Cross-protocol auth brute-force analysis ----------------------
    setting :auth_window, type: :integer, default: 900, min: 1, env: "MAIL_ON_RAILS_AUTH_WINDOW",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Failure-counting window for the auth throttle, seconds"
    setting :auth_max_ip_failures, type: :integer, default: 20, min: 1, env: "MAIL_ON_RAILS_AUTH_MAX_IP_FAILURES",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Failures per IP within the window before blocking"
    setting :auth_max_account_failures, type: :integer, default: 10, min: 1, env: "MAIL_ON_RAILS_AUTH_MAX_ACCOUNT_FAILURES",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Failures per account within the window before blocking"
    setting :auth_ip_block, type: :integer, default: 900, min: 1, env: "MAIL_ON_RAILS_AUTH_IP_BLOCK",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "IP block duration, seconds"
    setting :auth_account_block, type: :integer, default: 300, min: 1, env: "MAIL_ON_RAILS_AUTH_ACCOUNT_BLOCK",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Account block duration, seconds"
    setting :auth_auto_ban, type: :boolean, default: false, env: "MAIL_ON_RAILS_AUTH_AUTO_BAN",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Permanently ban the source IP of a failed SMTP/IMAP login (a banned-IP row like a manual ban: " \
                  "every listener and the web login refuse it until it is removed on the auth attempts page). " \
                  "No exceptions - your own devices included, so a stale password on your phone bans your own " \
                  "address - other than a local/private source address, which behind a proxy or a Docker bridge " \
                  "is every client at once. An IPv6 source is banned as its whole /64, the unit providers " \
                  "assign per customer; where a provider hands single addresses from one /64 to many " \
                  "customers, one bad login bans all of them (default off; the temporary throttle applies " \
                  "either way)"
    setting :auth_auto_ban_failures, type: :integer, default: 1, min: 1, env: "MAIL_ON_RAILS_AUTH_AUTO_BAN_FAILURES",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Failed logins from one IP within the window before auth_auto_ban bans it (1 = the first failure)"
    setting :auth_log_passwords, type: :boolean, default: false, env: "MAIL_ON_RAILS_AUTH_LOG_PASSWORDS",
            scope: :dynamic, category: :auth_bruteforce,
            desc: "Keep the password from every failed login, whether or not the address exists here, and " \
                  "show it on the auth attempts page, so a guess can be checked against old or breached " \
                  "passwords. Only plaintext logins carry one (SMTP/IMAP PLAIN and LOGIN, the web sign-in); " \
                  "SCRAM never reveals it, and noise past the per-IP cap keeps none. Encrypted at rest and " \
                  "pruned with the row. Most failures on real addresses are people mistyping, so this stores " \
                  "working credentials for these mailboxes (default off)"

    # -- Where a login may come from ------------------------------------
    # Enforced when a login is attempted over SMTP or IMAP - see
    # Store::Base#authenticate and Netserv::LoginAllowlist. Mail arriving
    # on the MX port and the web UI's own sign-in are never restricted.
    setting :login_allowed_countries, type: :list, default: [], env: "MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES",
            scope: :dynamic, category: :auth_bruteforce,
            validate: lambda { |value|
              bad = value.reject { |code| code.match?(/\A[A-Za-z]{2}\z/) }
              raise ArgumentError, "must be two-letter country codes, got #{bad.join(", ")}" if bad.any?
            },
            desc: "Two-letter country codes (CA, US, ...) whose addresses may log in over SMTP submission and IMAP. " \
                  "A login from anywhere else fails as if the password were wrong, whatever the password. It " \
                  "still counts as a failed login: it is throttled, shown on the auth attempts page as " \
                  "\"outside allowlist\" (\"right password\" when it would have worked - that password is known " \
                  "to someone else), and with auth_auto_ban on its address is banned. Incoming mail on port 25 " \
                  "and the web UI's sign-in are not restricted, but a banned address is refused there too: if " \
                  "you lock yourself out abroad, change this from another network. A country is where the " \
                  "address block is registered with the internet registries (refreshed weekly), not always " \
                  "where its user sits: a VPN, a satellite link or a foreign-registered provider can put you " \
                  "outside your own country - add such networks to login_allowed_networks. Loopback " \
                  "(login_allowlist_exempt_networks) and canary accounts are exempt; private and container " \
                  "addresses are not. Empty = no country restriction (default). Until the listed countries' " \
                  "ranges have been downloaded the country part is not in force: with no " \
                  "login_allowed_networks nothing is refused; with some, only those networks can log in, and " \
                  "a login from anywhere else fails without being banned (it may well be from a listed " \
                  "country). An import that would drop a country's ranges to none, or by more than a tenth, " \
                  "is refused and the previous ranges stay"
    setting :login_allowed_networks, type: :list, default: [], env: "MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS",
            scope: :dynamic, category: :auth_bruteforce, validate: VALID_NETWORKS,
            desc: "Addresses or CIDR ranges that may always log in over SMTP and IMAP, on top of " \
                  "login_allowed_countries: servers of yours that read a mailbox over IMAP or send through " \
                  "submission, an office or VPN address. Set on its own (no countries), these are the only " \
                  "addresses whose logins can succeed. Private addresses count like any other: a container " \
                  "or a tunnel endpoint that logs in must be listed"
    # Loopback only by default. Not every local/private address, as it
    # once was: that put every neighbour on a private network inside the
    # allowlist (see Netserv::LoginAllowlist#refuses?).
    setting :login_allowlist_exempt_networks, type: :list, default: %w[127.0.0.0/8 ::1],
            env: "MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS",
            scope: :dynamic, category: :auth_bruteforce, validate: VALID_NETWORKS,
            desc: "Source addresses or CIDR ranges the login allowlist (login_allowed_countries / " \
                  "login_allowed_networks) never refuses: loopback by default. Private and container-network " \
                  "addresses are NOT exempt - anything that shares a private network with the mail server " \
                  "would otherwise count as inside. If the listeners sit behind a proxy or NAT that hides " \
                  "client addresses (every client arrives as one private address), the allowlist cannot " \
                  "tell clients apart: list that address here, which lets everyone behind it in, or leave " \
                  "the allowlist off. A value set here replaces the default, so keep loopback in it if " \
                  "something on the host logs in. Automatic bans still never cover a local/private address"

    # -- Who the connection caps keep room for --------------------------
    # See Netserv::KnownSources and ConnLimiter. One pair for SMTP and
    # IMAP: the caps themselves stay per protocol (smtp_max_conn,
    # imap_max_conn and the per-IP ones). 20 % and 3 are sized against
    # those defaults: 80 slots take 27 strangers' addresses to fill where
    # 10 used to do, 20 kept slots are two devices' worth of IMAP
    # connections, and 3 at a time is more than one sending MX opens to a
    # small site.
    setting :conn_reserve_percent, type: :integer, default: 20, min: 0, max: 90,
            env: "MAIL_ON_RAILS_CONN_RESERVE_PERCENT", scope: :dynamic, category: :auth_bruteforce,
            desc: "Share of each listener's connection cap (smtp_max_conn, imap_max_conn), in percent, kept for " \
                  "sources that logged in successfully within honeypot_collateral_days, are inside " \
                  "login_allowed_networks, or are local/private addresses. Every other source can only fill " \
                  "the rest, so strangers holding connections open cannot shut the owner's mail clients out. " \
                  "A source that only delivered mail in that time counts with the strangers here (0 keeps " \
                  "nothing back)"
    setting :max_conn_per_unknown_ip, type: :integer, default: 3, min: 1,
            env: "MAIL_ON_RAILS_MAX_CONN_PER_UNKNOWN_IP", scope: :dynamic, category: :auth_bruteforce,
            desc: "Concurrent connections, per protocol, from one address (IPv6: one /64) that has neither " \
                  "logged in nor delivered mail within honeypot_collateral_days; a source that has gets " \
                  "smtp_max_conn_per_ip / imap_max_conn_per_ip (which also caps this). A mail client on a " \
                  "network it has not used before is held to this until its first login lands, a few seconds"

    # -- Log retention --------------------------------------------------
    setting :trash_retention_days, type: :integer, default: 30, min: 1,
            scope: :dynamic, category: :retention,
            desc: "Days a message sits in Trash before permanent deletion"
    # min: 1 - the connection history is more than a display: it is what
    # idle_auto_ban counts, what spares a working address from an automatic
    # ban, and what tells the auth throttle a source is the account's own.
    # A 0 would have every prune run empty it and take all three with it.
    setting :conn_log_retention_days, type: :integer, default: 90, min: 1, env: "MAIL_ON_RAILS_CONN_LOG_RETENTION_DAYS",
            scope: :dynamic, category: :retention,
            desc: "Days closed-connection history is kept"
    # The daemons' ops-state projection (Netserv::OpsSync): how often each
    # listener syncs its live connections / lockouts / heartbeat to the
    # database and processes kicks, and how long a listener may go without
    # a heartbeat before other listeners treat it as dead and sweep its rows.
    setting :ops_sync_interval, type: :integer, default: 2, min: 1, max: 60, env: "MAIL_ON_RAILS_OPS_SYNC_INTERVAL",
            scope: :dynamic, category: :retention,
            desc: "Seconds between a listener's ops-state syncs (live connections, lockouts, heartbeat, kicks)"
    setting :ops_stale_after, type: :integer, default: 30, min: 5, max: 3600, env: "MAIL_ON_RAILS_OPS_STALE_AFTER",
            scope: :dynamic, category: :retention,
            desc: "Seconds without a heartbeat before a listener's ops rows are swept as dead"
    # No floor: 0 is a real choice here ("counters only"). The rows a
    # zero gives up are display - logins and deliveries always get their
    # own row, and the idle counts live on the counter rows too.
    setting :conn_log_max_rows_per_ip, type: :integer, default: 50, env: "MAIL_ON_RAILS_CONN_LOG_MAX_ROWS_PER_IP",
            scope: :dynamic, category: :retention,
            desc: "Closed-connection rows kept per IP (IPv6: per /64) per rollup window before further ones are " \
                  "only counted. 0 keeps counters only for connections that neither logged in nor delivered " \
                  "mail: no individual rows and no captured transcripts for them (idle counting is unaffected)"
    setting :conn_log_rollup_window, type: :integer, default: 3600, min: 1, env: "MAIL_ON_RAILS_CONN_LOG_ROLLUP_WINDOW",
            scope: :dynamic, category: :retention,
            desc: "Rollup window for connection-log pruning, seconds"
    setting :transcript_retention_days, type: :integer, default: 7, min: 1, env: "MAIL_ON_RAILS_TRANSCRIPT_RETENTION_DAYS",
            scope: :dynamic, category: :retention,
            desc: "Days captured session transcripts (smtp/imap_trace_capture) are kept"
    # min: 1 on both - neither zero is an "off". A 0-day retention has
    # every prune run empty the attempt log, and a 0-row allowance turns
    # every attempt into a bare count: the row that says "right password,
    # from outside the allowlist" is never written.
    setting :auth_log_retention_days, type: :integer, default: 30, min: 1, env: "MAIL_ON_RAILS_AUTH_LOG_RETENTION_DAYS",
            scope: :dynamic, category: :retention,
            desc: "Days auth-attempt history is kept"
    setting :auth_log_max_rows_per_ip, type: :integer, default: 50, min: 1, env: "MAIL_ON_RAILS_AUTH_LOG_MAX_ROWS_PER_IP",
            scope: :dynamic, category: :retention,
            desc: "Auth-attempt rows kept per IP (IPv6: per /64) per rollup window before further attempts are " \
                  "only counted; checked guesses at addresses that exist get four times this allowance"
    setting :auth_log_rollup_window, type: :integer, default: 3600, min: 1, env: "MAIL_ON_RAILS_AUTH_LOG_ROLLUP_WINDOW",
            scope: :dynamic, category: :retention,
            desc: "Rollup window for auth-log pruning, seconds"

    # -- Honeypot -------------------------------------------------------
    # min: 1 - a 0 does not switch the honeypot off (hits are still
    # recorded and banned), it only has every prune run delete them all.
    setting :honeypot_retention_days, type: :integer, default: 365, min: 1, env: "MAIL_ON_RAILS_HONEYPOT_RETENTION_DAYS",
            scope: :dynamic, category: :honeypot,
            desc: "Days honeypot events are kept"
    setting :honeypot_block_seconds, type: :integer, default: 3600, min: 1, env: "MAIL_ON_RAILS_HONEYPOT_BLOCK_SECONDS",
            scope: :dynamic, category: :honeypot,
            desc: "Temporary block duration for a triggered honeypot canary, seconds"
    # min: 1 - a 0 reads as "nothing is recent", which silently removes the
    # working-address exemption from every automatic ban.
    setting :honeypot_collateral_days, type: :integer, default: 7, min: 1, env: "MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS",
            scope: :dynamic, category: :honeypot,
            desc: "Lookback for legitimate traffic before auto-banning a shared IP, days (also how far back " \
                  "idle_auto_ban looks for a login or a delivery, and how long after a successful login an " \
                  "address is still let past a temporary block on that account caused by other addresses' " \
                  "failed logins; connection history older than conn_log_retention_days is gone either way)"
    setting :honeypot_allowlist, type: :list, default: [], env: "MAIL_ON_RAILS_HONEYPOT_ALLOWLIST",
            scope: :dynamic, category: :honeypot, validate: VALID_NETWORKS,
            desc: "Addresses or CIDR ranges never auto-banned by the honeypot (the probe ban, the idle ban, a " \
                  "canary's temporary block) and never folded into a wider automatic ban or covered by an " \
                  "imported DROP entry; failed logins from them are still throttled and, with auth_auto_ban, banned"
    # A stranger sets the honeypot table's growth rate (one probe line, then
    # a session of NOOPs, is a 128 KiB row and a DNS job) - the same reason
    # ClosedConnection and AuthAttempt roll up per address. min: 1 so the
    # cap can never read as "off".
    setting :honeypot_max_events_per_ip, type: :integer, default: 20, min: 1,
            env: "MAIL_ON_RAILS_HONEYPOT_MAX_EVENTS_PER_IP",
            scope: :dynamic, category: :honeypot,
            desc: "Honeypot events recorded per source address (IPv6: per /64) per honeypot_cap_window; " \
                  "further hits from that address inside the window are answered but not stored (the last " \
                  "stored event notes that the cap was reached)"
    setting :honeypot_cap_window, type: :integer, default: 3600, min: 60, env: "MAIL_ON_RAILS_HONEYPOT_CAP_WINDOW",
            scope: :dynamic, category: :honeypot,
            desc: "Window for the per-address honeypot event cap, seconds"
    setting :protocol_auto_ban, type: :boolean, default: false, env: "MAIL_ON_RAILS_PROTOCOL_AUTO_BAN",
            scope: :dynamic, category: :honeypot,
            desc: "Permanently ban the source IP of a session that speaks something other than mail at a " \
                  "listener: an HTTP request, an SSH or SIP handshake, a TLS handshake on a plaintext port, " \
                  "random binary, or an exploit-probe payload (a banned-IP row like a manual ban: every " \
                  "listener and the web login refuse it until it is removed on the auth attempts page). " \
                  "A mail client set to the wrong port or security type bans your own address too; the only " \
                  "exceptions are the honeypot allowlist, a local/private source address (behind a proxy it is " \
                  "everyone), and an address that logged in or delivered mail within honeypot_collateral_days " \
                  "- a relay forwarding a message whose recipient merely looks like an exploit must not be " \
                  "banned (default off; hits are recorded on the honeypot page either way)"
    setting :idle_auto_ban, type: :boolean, default: false, env: "MAIL_ON_RAILS_IDLE_AUTO_BAN",
            scope: :dynamic, category: :honeypot,
            desc: "Permanently ban an address that keeps connecting to the mail ports without ever doing " \
                  "mail work - a banner or certificate grab, EHLO and gone, a login port nobody logs in on, " \
                  "a connection held open in silence. A session that tries to log in, sends MAIL FROM or " \
                  "trips the honeypot is not counted, unless nothing came of the attempt (a login command " \
                  "the server refused unchecked, a MAIL FROM with no accepted recipient) and the peer then " \
                  "held the connection until the server's own timeout closed it. Decided ten minutes after " \
                  "idle_auto_ban_sessions such " \
                  "connections inside idle_auto_ban_window, and never for: a honeypot-allowlisted or local " \
                  "address, one that logged in or delivered mail within honeypot_collateral_days (open " \
                  "sessions included), or one whose confirmed reverse DNS is under idle_auto_ban_exempt_ptr. " \
                  "Put uptime monitors and the deploy host's own addresses on the honeypot allowlist first " \
                  "(default off; the idle counts show on the /smtp and /imap pages either way)"
    setting :idle_auto_ban_sessions, type: :integer, default: 3, min: 1, env: "MAIL_ON_RAILS_IDLE_AUTO_BAN_SESSIONS",
            scope: :dynamic, category: :honeypot,
            desc: "Idle connections from one address (SMTP and IMAP, every port, counted together) within " \
                  "the window before idle_auto_ban bans it"
    setting :idle_auto_ban_window, type: :integer, default: 86_400, min: 60, env: "MAIL_ON_RAILS_IDLE_AUTO_BAN_WINDOW",
            scope: :dynamic, category: :honeypot,
            desc: "Window idle_auto_ban counts idle connections over, seconds"
    setting :idle_auto_ban_exempt_ptr, type: :list,
            default: %w[google.com googlemail.com outlook.com yahoo.com yahoodns.net icloud.com apple.com
                        amazonses.com messagingengine.com internet.nl hardenize.com checktls.com
                        mxtoolbox.com ssllabs.com],
            env: "MAIL_ON_RAILS_IDLE_AUTO_BAN_EXEMPT_PTR",
            scope: :dynamic, category: :honeypot,
            desc: "Reverse-DNS suffixes idle_auto_ban never bans: big senders that open a connection and " \
                  "leave without delivering, and TLS/MTA-STS testers. Matched against forward-confirmed PTR " \
                  "names only, looked up once when a ban is due. A value set here replaces the default list. " \
                  "Never list a hosting cloud's customer space (amazonaws.com, googleusercontent.com) - " \
                  "that is where scanners live"
    setting :honeypot_banner, type: :string, default: nil, env: "MAIL_ON_RAILS_HONEYPOT_BANNER",
            scope: :static, category: :honeypot, normalize: BLANK_TO_NIL,
            desc: "Deceptive product banner in SMTP/IMAP greetings (boot-only; blank: real banner)"

    # -- Identity -------------------------------------------------------
    setting :smtp_helo_hostname, type: :string, default: nil, env: "SMTP_HELO_HOST",
            scope: :dynamic, category: :identity,
            normalize: ->(value) { v = value.strip.downcase; v.empty? ? nil : v },
            validate: VALID_HOSTNAME,
            desc: "Hostname announced in SMTP banners and outbound HELO"
    setting :smtp_vrfy_response, type: :string, default: "252", env: "SMTP_VRFY_RESPONSE",
            scope: :dynamic, category: :identity,
            validate: lambda { |value|
              unless %w[252 502].include?(value)
                raise ArgumentError, "must be 252 or 502"
              end
            },
            desc: "Reply to the VRFY command: 252 (cannot verify, accepts anyway) or 502 (refused as not implemented)"
    setting :dns_check_nameservers, type: :list, default: %w[1.1.1.1 8.8.8.8],
            env: "MAIL_ON_RAILS_DNS_CHECK_NAMESERVERS",
            scope: :dynamic, category: :identity,
            desc: "Resolvers used for domain DNS verification"

    # -- Network / TLS (boot-only) -------------------------------------
    setting :smtp_host, type: :string, default: "0.0.0.0", env: "SMTP_HOST",
            scope: :static, category: :network,
            desc: "SMTP bind address (\"::\" listens dual-stack, IPv6 and IPv4)"
    setting :smtp_port, type: :integer, default: 1025, min: 1, max: 65_535, env: "SMTP_PORT",
            scope: :static, category: :network, desc: "SMTP MX listener port (STARTTLS)"
    setting :smtp_submission_port, type: :integer, default: 1587, min: 1, max: 65_535, env: "SMTP_SUBMISSION_PORT",
            scope: :static, category: :network, desc: "SMTP submission port (STARTTLS)"
    setting :smtps_port, type: :integer, default: 1465, min: 1, max: 65_535, env: "SMTPS_PORT",
            scope: :static, category: :network, desc: "SMTP submission port (implicit TLS)"
    setting :imap_host, type: :string, default: "0.0.0.0", env: "MAIL_ON_RAILS_HOST",
            scope: :static, category: :network,
            desc: "IMAP bind address (\"::\" listens dual-stack, IPv6 and IPv4)"
    setting :imap_port, type: :integer, default: 1143, min: 1, max: 65_535, env: "MAIL_ON_RAILS_IMAP_PORT",
            scope: :static, category: :network, desc: "IMAP listener port (STARTTLS)"
    setting :imaps_port, type: :integer, default: 1993, min: 1, max: 65_535, env: "MAIL_ON_RAILS_IMAPS_PORT",
            scope: :static, category: :network, desc: "IMAP listener port (implicit TLS)"
    setting :smtp_tls_cert, type: :string, default: nil, env: "SMTP_TLS_CERT",
            scope: :static, category: :tls, desc: "SMTP TLS certificate path (PEM)"
    setting :smtp_tls_key, type: :string, default: nil, env: "SMTP_TLS_KEY",
            scope: :static, category: :tls, desc: "SMTP TLS private key path (PEM)"
    setting :smtp_tls_dir, type: :string, default: "storage/tls", env: "SMTP_TLS_DIR",
            scope: :static, category: :tls, desc: "Directory for the self-signed development cert (SMTP)"
    setting :smtp_tls_hosts, type: :list, default: %w[localhost], env: "SMTP_TLS_HOSTS",
            scope: :static, category: :tls, desc: "SANs on the self-signed development cert (SMTP)"
    setting :imap_tls_cert, type: :string, default: nil, env: "MAIL_ON_RAILS_TLS_CERT",
            scope: :static, category: :tls, desc: "IMAP TLS certificate path (PEM)"
    setting :imap_tls_key, type: :string, default: nil, env: "MAIL_ON_RAILS_TLS_KEY",
            scope: :static, category: :tls, desc: "IMAP TLS private key path (PEM)"
    setting :imap_tls_dir, type: :string, default: "storage/tls", env: "MAIL_ON_RAILS_TLS_DIR",
            scope: :static, category: :tls, desc: "Directory for the self-signed development cert (IMAP)"
    setting :imap_tls_hosts, type: :list, default: %w[localhost], env: "MAIL_ON_RAILS_TLS_HOSTS",
            scope: :static, category: :tls, desc: "SANs on the self-signed development cert (IMAP)"
  end
end
