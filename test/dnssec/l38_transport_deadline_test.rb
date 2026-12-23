# frozen_string_literal: true

require "test_helper"
require "hostile_dns"

# Audit 2026-12-22 L38: one DNSSEC query had no deadline (the socket
# timeout restarts with every read, and the resolver's time budget was
# only looked at between queries); a TCP-level failure ended the query
# without asking the other nameservers; and four stray datagrams made the
# transport give up on a server before its reply arrived.
class L38TransportDeadlineTest < Minitest::Test
  Transport = MailOnRails::Dnssec::Transport

  def teardown
    @servers&.each(&:close)
  end

  def serve(server)
    (@servers ||= []) << server
    server
  end

  def transport(*servers, timeout:, port: servers.first.port)
    Transport.new(nameservers: servers.map { |s| s.is_a?(String) ? s : "127.0.0.1" }, port: port,
                  fallback_nameservers: [], timeout: timeout)
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def elapsed
    started = monotonic
    yield
    monotonic - started
  end

  test "a TCP reply dripped inside the socket timeout ends when the timeout does" do
    dripper = serve(HostileDns.dripper(every: 0.1))
    error = nil
    took = elapsed do
      error = assert_raises(Transport::TempError) do
        transport(dripper, timeout: 1).query("example.test.", "MX")
      end
    end

    assert_match(/TimeoutError/, error.message)
    # One window for the UDP exchange (answered at once), one for TCP.
    assert_operator took, :<, 2.5
    assert_equal 1, dripper.tcp_queries
  end

  test "a query does not outlast the deadline it is given" do
    dripper = serve(HostileDns.dripper(every: 0.1))
    took = elapsed do
      assert_raises(Transport::TempError) do
        transport(dripper, timeout: 30).query("example.test.", "MX", deadline: monotonic + 0.5)
      end
    end

    assert_operator took, :<, 1.5
  end

  test "a deadline already past sends nothing" do
    silent = serve(HostileDns::Server.new)
    error = assert_raises(Transport::TempError) do
      transport(silent, timeout: 5).query("example.test.", "MX", deadline: monotonic - 1)
    end

    assert_match(/out of time/, error.message)
    assert_equal 0, silent.udp_queries
  end

  test "the resolver's time budget holds inside a query" do
    dripper = serve(HostileDns.dripper(every: 0.1))
    resolver = MailOnRails::Dnssec::Resolver.new(transport: transport(dripper, timeout: 30), budget: { seconds: 1 })

    took = elapsed do
      assert_raises(Transport::TempError) { resolver.resolve("example.test.", "MX") }
    end

    assert_operator took, :<, 2.5
  end

  test "a transport that takes no deadline is still called with two arguments" do
    plain = Class.new do
      attr_reader :asked

      def query(name, type)
        @asked = [ name, type.to_s ]
        raise Transport::TempError, "nothing here"
      end
    end.new

    resolver = MailOnRails::Dnssec::Resolver.new(transport: plain)
    assert_raises(Transport::TempError) { resolver.resolve("example.test.", "MX") }
    assert_equal [ "example.test.", "MX" ], plain.asked
  end

  test "a server that hangs up on TCP is a failed server: the next one is asked" do
    broken = serve(HostileDns::Server.new(udp: ->(query) { HostileDns.answer(query, flags: HostileDns::TC) },
                                          tcp: ->(conn, _query) { conn.close }))
    healthy = serve(HostileDns::Server.new(ip: "127.0.0.2", port: broken.port,
                                           udp: ->(query) { HostileDns.answer(query) }))

    reply = transport("127.0.0.1", "127.0.0.2", timeout: 2, port: broken.port).query("example.test.", "DNSKEY")

    assert_equal Dnsruby::RCode.NOERROR, reply.rcode
    assert_equal 1, broken.tcp_queries
    assert_equal 1, healthy.udp_queries
  end

  test "a TCP reply to some other question is a failed server too, and the error says which" do
    wrong = lambda do |conn, query|
      other = query.b.dup
      other.setbyte(0, other.getbyte(0) ^ 0xff)
      conn.write([ other.bytesize ].pack("n") + HostileDns.answer(other))
    end
    broken = serve(HostileDns::Server.new(udp: ->(query) { HostileDns.answer(query, flags: HostileDns::TC) }, tcp: wrong))

    error = assert_raises(Transport::TempError) { transport(broken, timeout: 2).query("example.test.", "DNSKEY") }
    assert_match(/127\.0\.0\.1: DNS TCP reply id mismatch/, error.message)
  end

  test "stray datagrams do not use the server up: the reply behind them is read" do
    flooded = serve(HostileDns::Server.new(udp: lambda do |query|
      strays = (1..8).map do |i|
        stray = HostileDns.answer(query)
        stray.setbyte(0, stray.getbyte(0) ^ i)
        stray
      end
      strays + [ [ 0.2, HostileDns.answer(query) ] ]
    end))

    reply = transport(flooded, timeout: 2).query("example.test.", "MX")
    assert_equal Dnsruby::RCode.NOERROR, reply.rcode
  end

  test "nothing but stray datagrams is a timeout, after the timeout" do
    flooded = serve(HostileDns::Server.new(udp: lambda do |query|
      (1..8).map do |i|
        stray = HostileDns.answer(query)
        stray.setbyte(1, stray.getbyte(1) ^ i)
        stray
      end
    end))

    took = elapsed do
      assert_raises(Transport::TempError) { transport(flooded, timeout: 0.5).query("example.test.", "MX") }
    end
    assert_operator took, :>=, 0.4
    assert_operator took, :<, 2
  end
end
