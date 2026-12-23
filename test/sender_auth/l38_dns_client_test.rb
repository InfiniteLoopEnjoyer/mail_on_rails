# frozen_string_literal: true

require "test_helper"
require "resolv"
require "hostile_dns"
require "mail_on_rails/sender_auth/dns"

# Audit 2026-12-22 L38 and the DNS Info items, for the plain client behind
# SPF, DKIM and DMARC: the same transport shapes as Dnssec::Transport, and
# a name DNS cannot carry escaping as Resolv::ResolvError.
class L38DnsClientTest < Minitest::Test
  Dns = MailOnRails::SenderAuth::Dns

  def teardown
    @servers&.each(&:close)
  end

  def serve(server)
    (@servers ||= []) << server
    server
  end

  def client(*addresses, port:, timeout: 2)
    Dns.new(nameservers: addresses, port: port, timeout: timeout, cache_ttl: 0)
  end

  def elapsed
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  test "a server that hangs up on TCP is a failed server: the next one is asked" do
    broken = serve(HostileDns::Server.new(udp: ->(query) { HostileDns.answer(query, flags: HostileDns::TC) },
                                          tcp: ->(conn, _query) { conn.close }))
    healthy = serve(HostileDns::Server.new(ip: "127.0.0.2", port: broken.port,
                                           udp: ->(query) { HostileDns.answer(query) }))

    assert_equal [], client("127.0.0.1", "127.0.0.2", port: broken.port).txt("example.test")
    assert_equal 1, broken.tcp_queries
    assert_equal 1, healthy.udp_queries
  end

  test "with no other server, the TCP failure is a TempError that names it" do
    broken = serve(HostileDns::Server.new(udp: ->(query) { HostileDns.answer(query, flags: HostileDns::TC) },
                                          tcp: ->(conn, _query) { conn.close }))

    error = assert_raises(Dns::TempError) { client("127.0.0.1", port: broken.port).txt("example.test") }
    assert_match(/127\.0\.0\.1: DNS TCP reply truncated/, error.message)
  end

  test "a TCP reply dripped inside the socket timeout ends when the timeout does" do
    dripper = serve(HostileDns.dripper(every: 0.1))

    took = elapsed do
      assert_raises(Dns::TempError) { client("127.0.0.1", port: dripper.port, timeout: 1).txt("example.test") }
    end
    assert_operator took, :<, 2.5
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

    assert_equal [], client("127.0.0.1", port: flooded.port).txt("example.test")
  end

  # The reviewer's names: what Dnsruby renders an MX target of unusual
  # octets as, handed back to the plain client for its A/AAAA lookup.
  test "a name DNS cannot carry is a TempError from every lookup, with nothing sent" do
    silent = serve(HostileDns::Server.new)
    dns = client("127.0.0.1", port: silent.port)
    [ "#{"\\255" * 63}.evil.test", "#{"a" * 64}.evil.test", "#{(("a" * 60) + ".") * 5}evil.test" ].each do |name|
      %i[a aaaa txt mx].each do |lookup|
        error = assert_raises(Dns::TempError, "#{lookup} #{name[0, 20]}") { dns.public_send(lookup, name) }
        assert_match(/cannot carry/, error.message)
      end
    end
    assert_equal 0, silent.udp_queries
  end

  test "the unusable name is not remembered as a name without records" do
    silent = serve(HostileDns::Server.new)
    dns = Dns.new(nameservers: [ "127.0.0.1" ], port: silent.port, timeout: 1, cache_ttl: 60)

    2.times { assert_raises(Dns::TempError) { dns.a("#{"a" * 64}.evil.test") } }
  end
end
