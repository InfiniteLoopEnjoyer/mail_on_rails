# frozen_string_literal: true

require "test_helper"
require "tmpdir"
require "timeout"
require "mail_on_rails/netserv/server"

# The listener socket and the accept-time peer address: a "::" bind is
# dual-stack, IPv4 peers off it read as plain IPv4 (not v4-mapped), and a
# host without IPv6 gets an IPv4 listener plus a warning instead of a
# dead accept loop.
class ListenerTest < Minitest::Test
  class FakeStore
    attr_reader :logged

    def initialize = @logged = []
    def log(level, message) = @logged << [ level, message ]
    def banned_cidrs = []
  end

  class Server < MailOnRails::Netserv::Server
    def protocol_name = "TEST"
  end

  def setup
    @store = FakeStore.new
    @server = Server.new(@store, [], nil)
    @cleanup = []
  end

  def teardown
    @cleanup.each { |c| c.call rescue nil }
  end

  def listener(host)
    socket = @server.send(:build_listener, host, 0)
    @cleanup << -> { socket.close }
    socket
  end

  # Connects to +listener+ from +client_host+, accepts, and returns the
  # peer address the server would key on.
  def accepted_peer_ip(listener, client_host)
    port = listener.local_address.ip_port
    client = TCPSocket.new(client_host, port)
    @cleanup << -> { client.close }
    socket, addr = listener.accept
    @cleanup << -> { socket.close }
    @server.send(:peer_ip, socket, addr)
  end

  def ipv6_available?
    Socket.new(:INET6, :STREAM).close
    true
  rescue Errno::EAFNOSUPPORT
    false
  end

  test "a :: listener reports IPv4 peers as plain IPv4" do
    skip "no IPv6 stack" unless ipv6_available?
    socket = listener("::")

    assert_equal "127.0.0.1", accepted_peer_ip(socket, "127.0.0.1")
    assert_empty @store.logged
  end

  test "a :: listener reports IPv6 peers canonically" do
    skip "no IPv6 stack" unless ipv6_available?
    socket = listener("::")

    assert_equal "::1", accepted_peer_ip(socket, "::1")
  end

  test "an IPv4 listener is unchanged" do
    socket = listener("127.0.0.1")

    assert_equal "127.0.0.1", accepted_peer_ip(socket, "127.0.0.1")
  end

  test "a :: bind on a host without IPv6 falls back to 0.0.0.0 with a warning" do
    original = @server.method(:bind_listener)
    @server.define_singleton_method(:bind_listener) do |addr|
      raise Errno::EADDRNOTAVAIL, "bind" if addr.ipv6?

      original.call(addr)
    end
    socket = listener("::")

    assert socket.local_address.ipv4?
    assert_equal "0.0.0.0", socket.local_address.ip_address
    assert_equal "127.0.0.1", accepted_peer_ip(socket, "127.0.0.1")
    warning = @store.logged.find { |level, _| level == :warn }&.last
    assert_match(/cannot bind ::.*IPv6 unavailable.*0\.0\.0\.0/, warning.to_s)
  end

  test "a bind failure on a specific IPv6 address is not papered over" do
    original = @server.method(:bind_listener)
    @server.define_singleton_method(:bind_listener) do |addr|
      raise Errno::EADDRNOTAVAIL, "bind" if addr.ipv6?

      original.call(addr)
    end

    assert_raises(Errno::EADDRNOTAVAIL) { @server.send(:build_listener, "2001:db8::1", 0) }
  end
end

# The accept loop under resource exhaustion: accept(2) failing with
# EMFILE (the process is out of descriptors - a flood, or a leak) must not
# end the accept thread, which would leave the port bound and deaf until
# the Runtime monitor restarts the server. It backs off, logs once per
# burst, and serves the next connection normally.
class AcceptLoopTest < Minitest::Test
  class FakeStore
    attr_reader :logged

    def initialize = @logged = []
    def log(level, message) = @logged << [ level, message ]
    def banned_cidrs = []
  end

  # The smallest session the scaffolding will run: greets and hangs up.
  class HelloSession
    def initialize(socket, _store, _spec, _ctx)
      @socket = socket
    end

    def run
      @socket.write("220 hello\r\n")
    end

    def live_info = {}
  end

  class Server < MailOnRails::Netserv::Server
    MAX_CONNECTIONS = 4
    OPS_SYNC_INTERVAL = 60

    def protocol_name = "TEST"
    def busy_line = "421 busy"
    def listener_label(spec) = "test:#{spec[:port]}"
    def session_class = HelloSession
  end

  # A listener whose accept fails with the scripted errors first, then
  # behaves like the real socket underneath.
  class FlakyListener
    def initialize(real, failures)
      @real = real
      @failures = failures
    end

    def accept
      raise @failures.shift if @failures.any?

      @real.accept
    end

    def close = @real.close
    def closed? = @real.closed?
    def local_address = @real.local_address
  end

  def setup
    @store = FakeStore.new
    @real = Socket.new(:INET, :STREAM)
    @real.setsockopt(:SOCKET, :REUSEADDR, true)
    @real.bind(Addrinfo.tcp("127.0.0.1", 0))
    @real.listen(5)
    @port = @real.local_address.ip_port
  end

  def teardown
    @server&.shutdown(drain: 1)
    @thread&.join(2)
    @real.close unless @real.closed?
  end

  def run_server(failures)
    listener = FlakyListener.new(@real, failures)
    @server = Server.new(@store, [ { tcp_server: listener, port: @port, host: "127.0.0.1" } ], nil)
    @thread = Thread.new { @server.run }
    assert @server.wait_ready(5), "the listener must come up"
  end

  def greeting
    client = TCPSocket.new("127.0.0.1", @port)
    client.timeout = 5
    client.gets
  ensure
    client&.close
  end

  test "EMFILE on accept is retried, logged once, and the next connection is served" do
    run_server([ Errno::EMFILE.new("accept"), Errno::EMFILE.new("accept") ])

    assert_equal "220 hello\r\n", greeting
    assert @server.healthy?, "the accept thread must survive resource exhaustion"
    starvation = @store.logged.select { |_level, message| message.include?("cannot accept") }
    assert_equal 1, starvation.size, "one log line per burst, not per failed accept"
    assert_match(/EMFILE/, starvation.first.last)
  end

  test "an aborted connection is skipped silently" do
    run_server([ Errno::ECONNABORTED.new("accept") ])

    assert_equal "220 hello\r\n", greeting
    assert_empty @store.logged.select { |level, _| level == :error }
  end
end

# What the teardown path tells the store about a connection that did no
# mail work (info[:idle], the idle_auto_ban accounting): the session's own
# verdict, a failed implicit-TLS handshake the session never saw - and
# nothing at all for a connection WE ended, which says nothing about the
# peer.
class IdleReportTest < Minitest::Test
  class RecordingStore
    attr_reader :closed

    def initialize = @closed = Queue.new
    def log(_level, _message) = nil
    def banned_cidrs = []
    def record_closed_connection(info) = @closed << info
  end

  # Greets, then waits for the peer (or the server) to end the connection.
  class QuietSession
    def initialize(socket, _store, _spec, _ctx)
      @socket = socket
    end

    def run
      @socket.write("220 hello\r\n")
      @socket.gets
    end

    def live_info = {}
    def idle_reason = "silent"
  end

  class Server < MailOnRails::Netserv::Server
    MAX_CONNECTIONS = 4
    OPS_SYNC_INTERVAL = 60

    def protocol_name = "TEST"
    def busy_line = "421 busy"
    def listener_label(spec) = "test:#{spec[:port]}"
    def session_class = QuietSession
  end

  def setup
    @store = RecordingStore.new
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.local_address.ip_port
  end

  def teardown
    @server&.shutdown(drain: 1)
    @thread&.join(2)
    @listener.close unless @listener.closed?
  end

  def run_server(tls: nil, spec: {})
    @server = Server.new(@store, [ { tcp_server: @listener, port: @port, host: "127.0.0.1" }.merge(spec) ], tls)
    @thread = Thread.new { @server.run }
    assert @server.wait_ready(5), "the listener must come up"
  end

  def connect
    client = TCPSocket.new("127.0.0.1", @port)
    client.timeout = 5
    client
  end

  def closed_info = Timeout.timeout(5) { @store.closed.pop }

  def wait_for_session
    Timeout.timeout(5) { sleep 0.01 until @server.connections.any? }
  end

  test "a peer that leaves hands the store the session's verdict" do
    run_server
    client = connect
    client.gets
    client.close

    assert_equal "silent", closed_info[:idle]
  end

  test "a kicked connection is not held against the peer" do
    run_server
    client = connect
    client.gets
    wait_for_session

    assert_equal 1, @server.kick { |_ip| true }
    refute closed_info.key?(:idle)
  ensure
    client&.close
  end

  test "a connection cut by shutdown is not held against the peer" do
    run_server
    client = connect
    client.gets
    wait_for_session

    @server.shutdown(drain: 0)
    refute closed_info.key?(:idle)
  ensure
    client&.close
  end

  test "a failed implicit-TLS handshake is idle, though no session ever existed" do
    Dir.mktmpdir("mail_on_rails_tls") do |dir|
      pems = MailOnRails::Netserv::Tls.generate_self_signed([ "localhost" ])
      File.write(cert = File.join(dir, "cert.pem"), pems[:cert])
      File.write(key = File.join(dir, "key.pem"), pems[:key])
      File.chmod(0o600, key)
      run_server(tls: { cert_path: cert, key_path: key }, spec: { tls: :implicit })
    end
    client = connect
    client.write("EHLO plaintext.example.test\r\n")
    client.close

    assert_equal "tls_handshake_failed", closed_info[:idle]
  end
end

# M9 (22 Dec): the implicit-TLS handshake has one deadline for the whole
# exchange. The socket's read timeout is per read, so a peer sending its
# ClientHello a byte at a time, each inside that timeout, used to hold its
# thread and its connection slot until the session lifetime ran out.
class HandshakeDeadlineTest < Minitest::Test
  HANDSHAKE = 0.6

  class Store
    attr_reader :closed, :logged

    def initialize
      @closed = Queue.new
      @logged = Queue.new
    end

    def log(_level, message) = @logged << message
    def banned_cidrs = []
    def record_closed_connection(info) = @closed << info
  end

  class Session
    def initialize(socket, _store, _spec, _ctx)
      @socket = socket
    end

    def run
      @socket.write("220 hello\r\n")
      @socket.gets
    end

    def live_info = {}
  end

  class Server < MailOnRails::Netserv::Server
    MAX_CONNECTIONS = 1
    OPS_SYNC_INTERVAL = 60
    # Out of the way: these tests are about the deadline, the first line.
    HANDSHAKE_REAP_MARGIN = 60

    def protocol_name = "TEST"
    def busy_line = "421 busy"
    def listener_label(spec) = "test:#{spec[:port]}"
    def session_class = Session
  end

  class ReapingServer < Server
    HANDSHAKE_REAP_MARGIN = 0.2
  end

  PEMS = MailOnRails::Netserv::Tls.generate_self_signed([ "localhost" ])

  def setup
    @store = Store.new
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.local_address.ip_port
  end

  def run_server(klass = Server)
    @server = klass.new(@store, [ { tcp_server: @listener, port: @port, host: "127.0.0.1", tls: :implicit,
                                    handshake_timeout: HANDSHAKE } ], PEMS)
    @thread = Thread.new { @server.run }
    assert @server.wait_ready(5), "the listener must come up"
  end

  def teardown
    @server&.shutdown(drain: 1)
    @thread&.join(2)
    @listener.close unless @listener.closed?
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # The first bytes of a TLS 1.2 ClientHello record that announces more
  # than is ever sent.
  HELLO_START = [ 0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03 ].pack("C*") + ("\0" * 64)

  # Sends one byte every +gap+ seconds until the server closes the
  # connection; returns how long that took (nil when it never did).
  def trickle(client, gap:, give_up:)
    started = monotonic
    HELLO_START.each_byte do |byte|
      return monotonic - started if client.wait_readable(gap) && client.read_nonblock(1, exception: false).nil?
      return nil if monotonic - started > give_up

      client.write(byte.chr)
    end
    nil
  rescue Errno::ECONNRESET, Errno::EPIPE
    monotonic - started
  end

  test "a ClientHello trickled inside the read timeout is cut off at the handshake deadline" do
    run_server
    client = TCPSocket.new("127.0.0.1", @port)
    took = trickle(client, gap: HANDSHAKE / 3, give_up: HANDSHAKE * 8)

    assert took, "the server never closed a connection that trickled for #{HANDSHAKE * 8}s"
    assert_operator took, :<, HANDSHAKE * 3, "closed at the deadline, not at some later bound"
    info = Timeout.timeout(5) { @store.closed.pop }
    assert_equal "tls_handshake_failed", info[:idle]
    Timeout.timeout(5) { sleep 0.01 until @server.connections.empty? }
  ensure
    client&.close
  end

  test "the slot is free again after the deadline, and a real handshake still completes" do
    run_server
    held = TCPSocket.new("127.0.0.1", @port)
    held.write(HELLO_START[0, 4])
    Timeout.timeout(5) { @store.closed.pop }

    tcp = TCPSocket.new("127.0.0.1", @port)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
    ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
    ssl.connect
    assert_equal "220 hello\r\n", Timeout.timeout(5) { ssl.gets }
  ensure
    held&.close
    ssl&.close
    tcp&.close
  end

  test "Tls.accept takes a socket's own timeout as the total when given none" do
    server_side, client = UNIXSocket.pair
    server_side.timeout = HANDSHAKE
    ctx = MailOnRails::Netserv::Tls.context(PEMS)
    feeder = Thread.new { trickle(client, gap: HANDSHAKE / 3, give_up: HANDSHAKE * 8) }
    started = monotonic

    assert_raises(IO::TimeoutError) { MailOnRails::Netserv::Tls.accept(server_side, ctx) }
    assert_operator monotonic - started, :<, HANDSHAKE * 3
  ensure
    server_side&.close
    feeder&.join(HANDSHAKE * 9)
    client&.close
  end

  test "the reaper closes a connection whose handshake never returns" do
    run_server(ReapingServer)
    stuck = Queue.new
    original = MailOnRails::Netserv::Tls.method(:accept)
    MailOnRails::Netserv::Tls.define_singleton_method(:accept) do |raw, _ctx, **|
      stuck << true
      raw.timeout = nil
      raw.read(1) # a handshake that ignores its deadline
      raise IOError, "closed"
    end
    client = TCPSocket.new("127.0.0.1", @port)
    Timeout.timeout(5) { stuck.pop }

    info = Timeout.timeout(HANDSHAKE * 8 + 5) { @store.closed.pop }
    assert_equal "tls_handshake_failed", info[:idle]
    assert_operator info[:duration_seconds], :>=, HANDSHAKE
    lines = Array.new(@store.logged.size) { @store.logged.pop }
    assert(lines.any? { |line| line.include?("TLS handshake never finished") }, lines.inspect)
  ensure
    MailOnRails::Netserv::Tls.define_singleton_method(:accept, original) if original
    client&.close
  end
end

# M6 (22 Dec): the connection cap keeps a share for sources that have
# logged in here. Ten strangers' addresses at the per-address cap used to
# hold every slot; the owner's client got the busy line.
class ReservedSlotsTest < Minitest::Test
  OWNER_HOME = "198.51.100.7"

  class Store
    def log(_level, _message) = nil
    def banned_cidrs = []
    def known_sources = { logins: [ OWNER_HOME ], deliveries: [] }
  end

  # Greets and holds the connection until the peer or the server ends it.
  class HoldingSession
    def initialize(socket, _store, _spec, _ctx)
      @socket = socket
    end

    def run
      @socket.write("220 hello\r\n")
      @socket.gets
    end

    def live_info = {}
  end

  class Server < MailOnRails::Netserv::Server
    MAX_CONNECTIONS = 20
    MAX_CONNECTIONS_PER_IP = 10
    OPS_SYNC_INTERVAL = 60

    # Every test peer is 127.0.0.1; the addresses the accept path sees
    # are scripted instead, one per connection in order.
    attr_reader :peers

    def initialize(*)
      super
      @peers = Queue.new
    end

    def conn_reserve_percent = 20
    def max_connections_per_unknown_ip = 2
    def protocol_name = "TEST"
    def busy_line = "421 busy"
    def listener_label(spec) = "test:#{spec[:port]}"
    def session_class = HoldingSession

    private

    def peer_ip(_socket, _addr = nil) = @peers.pop
  end

  def setup
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.local_address.ip_port
    @server = Server.new(Store.new, [ { tcp_server: @listener, port: @port, host: "127.0.0.1" } ], nil)
    @thread = Thread.new { @server.run }
    assert @server.wait_ready(5), "the listener must come up"
    @clients = []
  end

  def teardown
    @clients.each { |client| client.close rescue nil }
    @server&.shutdown(drain: 1)
    @thread&.join(2)
    @listener.close unless @listener.closed?
  end

  # Connects as +ip+ and returns the first line the server sends.
  def connect_as(ip)
    @server.peers << ip
    client = TCPSocket.new("127.0.0.1", @port)
    client.timeout = 5
    @clients << client
    client.gets
  end

  test "strangers at their per-address cap cannot take the slots kept for a source that logged in" do
    greetings = 10.times.flat_map { |i| Array.new(3) { connect_as("203.0.113.#{i + 1}") } }

    assert_equal 16, greetings.count("220 hello\r\n"), "sixteen of twenty slots are the strangers' to share"
    assert_equal 14, greetings.count("421 busy\r\n")
    10.times do |i|
      assert_equal [ "220 hello\r\n", "220 hello\r\n", "421 busy\r\n" ], greetings[i * 3, 3], "stranger #{i + 1}" if i < 8
    end
    assert_equal "421 busy\r\n", connect_as("203.0.113.200"), "an eleventh stranger finds no shared slot"
    assert_equal "220 hello\r\n", connect_as(OWNER_HOME), "the owner still gets a banner"
    assert_equal 17, @server.connections.size
  end
end

# What the reaper tells a session before the idle accounting asks it: a
# peer that held a connection until our own bound ended it is the case
# the held_* idle reasons exist for, and only the server knows it was the
# reaper and not the peer that closed the socket.
class ReapedIdleReportTest < Minitest::Test
  class Store
    attr_reader :closed

    def initialize = @closed = Queue.new
    def log(_level, _message) = nil
    def banned_cidrs = []
    def record_closed_connection(info) = @closed << info
  end

  # A session that sent MAIL FROM and then sat there.
  class HeldSession
    attr_writer :reaped

    def initialize(socket, _store, _spec, _ctx)
      @socket = socket
    end

    def run
      @socket.write("220 hello\r\n")
      @socket.gets
    end

    def live_info = {}
    def idle_reason = @reaped ? "held_after_mail_from" : nil
  end

  class Server < MailOnRails::Netserv::Server
    MAX_CONNECTIONS = 4
    OPS_SYNC_INTERVAL = 60

    def protocol_name = "TEST"
    def busy_line = "421 busy"
    def listener_label(spec) = "test:#{spec[:port]}"
    def session_class = HeldSession
  end

  def setup
    @store = Store.new
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.local_address.ip_port
  end

  def teardown
    @server&.shutdown(drain: 1)
    @thread&.join(2)
    @listener.close unless @listener.closed?
  end

  def run_server(lifetime)
    @server = Server.new(@store, [ { tcp_server: @listener, port: @port, host: "127.0.0.1",
                                     session_lifetime: lifetime } ], nil)
    @thread = Thread.new { @server.run }
    assert @server.wait_ready(5), "the listener must come up"
  end

  def connect
    client = TCPSocket.new("127.0.0.1", @port)
    client.timeout = 5
    client.gets
    client
  end

  test "a connection the reaper closed is reported with what the session says, told it was reaped" do
    run_server(0.3)
    client = connect

    assert_equal "held_after_mail_from", Timeout.timeout(5) { @store.closed.pop }[:idle]
  ensure
    client&.close
  end

  test "the same session is not idle when the peer leaves on its own" do
    run_server(30)
    connect.close

    refute Timeout.timeout(5) { @store.closed.pop }.key?(:idle)
  end

  test "a kick or a shutdown still leaves no mark" do
    run_server(30)
    client = connect
    Timeout.timeout(5) { sleep 0.01 until @server.connections.any? }

    assert_equal 1, @server.kick { |_ip| true }
    refute Timeout.timeout(5) { @store.closed.pop }.key?(:idle)
  ensure
    client&.close
  end
end

# Server#kick: the caller's matcher (the ban-list lookup OpsSync runs for
# every live session, every tick) must not run while the lifecycle lock is
# held - every accept and every teardown waits on that lock.
class KickLockTest < Minitest::Test
  class Server < MailOnRails::Netserv::Server
    def protocol_name = "TEST"
  end

  def setup
    @server = Server.new(ListenerTest::FakeStore.new, [], nil)
    @pairs = []
  end

  def teardown
    @pairs.flatten.each { |socket| socket.close rescue nil }
  end

  # Registers a live connection the way spawn_session does.
  def connection_from(ip)
    ours, theirs = UNIXSocket.pair
    @pairs << [ ours, theirs ]
    conn = Server::Conn.new(nil, nil, ip, { port: 25 }, Time.now, 0.0, nil, @pairs.size)
    @server.instance_variable_get(:@lifecycle).synchronize { @server.instance_variable_get(:@sessions)[ours] = conn }
    [ ours, conn ]
  end

  test "the matcher runs outside the lifecycle lock" do
    socket, conn = connection_from("203.0.113.9")
    lock = @server.instance_variable_get(:@lifecycle)
    held = []

    kicked = @server.kick do |_ip|
      held << lock.owned?
      @server.connections # takes the lifecycle lock: a deadlock if kick still held it
      true
    end

    assert_equal [ false ], held
    assert_equal 1, kicked
    assert socket.closed?
    assert_equal :kick, conn.ended_by
  end

  test "the matcher is asked once per address, and only matching peers are closed" do
    a1, = connection_from("203.0.113.9")
    a2, = connection_from("203.0.113.9")
    b, conn_b = connection_from("198.51.100.4")
    asked = []

    kicked = @server.kick { |ip| asked << ip; ip == "203.0.113.9" }

    assert_equal %w[198.51.100.4 203.0.113.9], asked.sort
    assert_equal 2, kicked
    assert a1.closed? && a2.closed?
    assert_not b.closed?
    assert_nil conn_b.ended_by
  end
end
