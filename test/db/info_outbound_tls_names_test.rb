# frozen_string_literal: true

require_relative "test_helper"
require "fake_resolver"
require "socket"
require "openssl"

# Two things about the names in an outbound TLS handshake (audit
# 2026-12-22, Info items):
#
#   - the unverified delivery paths ("TLS-Required: No", and plain
#     opportunistic) named the vetted IP address in SNI instead of the MX
#     host, because net-smtp falls back to the connect address when no
#     tls_hostname is given. A server that picks its certificate by SNI,
#     or refuses a malformed server name, fails such a handshake;
#   - the verified paths accepted a certificate that named the MX host
#     only in its subject CN. RFC 8461 wants a subjectAltName.
#
# A loopback STARTTLS server plays the MX; the client trusts a throwaway
# CA in place of the system store, and is otherwise the code under test.
class InfoOutboundTlsNamesTest < DbSuite::TestCase
  Deliverer = MailOnRails::OutboundDeliverer
  MX = "mx.dest.test"

  def setup
    super
    @servers = []
    @threads = []
    @ca_key = OpenSSL::PKey::EC.generate("prime256v1")
    @ca = certificate("/CN=TLS names test CA", @ca_key, ca: true)
    @store = OpenSSL::X509::Store.new
    @store.add_cert(@ca)
  end

  def teardown
    @servers.each { |server| server.close rescue nil }
    @threads.each(&:kill)
    MailOnRails::Settings.reset!
  end

  def certificate(subject, key, ca: false, san: nil)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = rand(1..1_000_000)
    cert.subject = OpenSSL::X509::Name.parse(subject)
    cert.issuer = ca ? cert.subject : @ca.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = ca ? cert : @ca
    cert.add_extension(factory.create_extension("basicConstraints", ca ? "CA:TRUE" : "CA:FALSE", true))
    cert.add_extension(factory.create_extension("subjectAltName", san)) if san
    cert.sign(@ca_key, "SHA256")
    cert
  end

  # A minimal STARTTLS MX presenting a certificate with +subject+ and
  # +san+. Returns [port, server names seen in SNI, messages received].
  def mx_server(subject: "/CN=#{MX}", san: "DNS:#{MX}")
    key = OpenSSL::PKey::EC.generate("prime256v1")
    context = OpenSSL::SSL::SSLContext.new
    context.cert = certificate(subject, key, san: san)
    context.key = key
    names = []
    received = []
    context.servername_cb = lambda do |(_socket, name)|
      names << name
      nil
    end
    server = TCPServer.new("127.0.0.1", 0)
    @servers << server
    @threads << Thread.new do
      loop do
        client = server.accept
        @threads << Thread.new(client) { |socket| converse(socket, context, received) }
      end
    rescue IOError, SystemCallError
      nil
    end
    [ server.addr[1], names, received ]
  end

  def converse(socket, context, received)
    socket.write("220 #{MX} ESMTP\r\n")
    while (line = socket.gets)
      case line
      when /\AEHLO/i then socket.write(socket.is_a?(OpenSSL::SSL::SSLSocket) ? "250 #{MX}\r\n" : "250-#{MX}\r\n250 STARTTLS\r\n")
      when /\ASTARTTLS/i
        socket.write("220 go ahead\r\n")
        socket = OpenSSL::SSL::SSLSocket.new(socket, context)
        socket.accept
      when /\A(MAIL|RCPT)/i then socket.write("250 ok\r\n")
      when /\ADATA/i
        socket.write("354 go\r\n")
        nil until socket.gets == ".\r\n"
        received << :message
        socket.write("250 queued\r\n")
      when /\AQUIT/i
        socket.write("221 bye\r\n")
        break
      end
    end
  rescue StandardError
    nil
  ensure
    socket.close rescue nil
  end

  # The deliverer with the test CA where the system trust store would
  # be; the context is otherwise the one pkix_ssl_context builds.
  def deliverer
    store = @store
    Deliverer.new(dns: FakeResolver.new({})).tap do |deliverer|
      deliverer.define_singleton_method(:pkix_ssl_context) do
        super().tap { |context| context.cert_store = store }
      end
    end
  end

  def outbound_message
    MailOnRails::SmtpOutboundMessage.new(id: 1, mail_from: "a@unhosted.test", recipient: "b@dest.test",
                                         data: "From: a@unhosted.test\r\nSubject: s\r\n\r\nx\r\n")
  end

  def send_to(port, mode)
    deliverer.send(:send_via, MX, port, outbound_message, policy: Deliverer::HostPolicy.new(mode: mode), address: "127.0.0.1")
  end

  # --- SNI on the unverified paths ---------------------------------------

  test "the unverified paths name the MX host in SNI, not the address they connect to" do
    %i[relaxed opportunistic].each do |mode|
      port, names, received = mx_server

      assert_equal :delivered, send_to(port, mode), mode.to_s
      assert_equal [ MX ], names, "#{mode}: server name sent in the handshake"
      assert_equal 1, received.size
    end
  end

  test "an unverified path still takes whatever certificate it is shown" do
    port, _names, received = mx_server(subject: "/CN=somebody.else.test", san: "DNS:somebody.else.test")

    assert_equal :delivered, send_to(port, :relaxed)
    assert_equal 1, received.size
  end

  # --- a matching SAN on the verified paths --------------------------------

  VERIFIED_MODES = %i[sts_enforce requiretls smarthost_starttls].freeze

  test "a certificate naming the MX host in a subjectAltName is accepted" do
    VERIFIED_MODES.each do |mode|
      port, _names, received = mx_server
      # REQUIRETLS additionally needs the extension advertised; the TLS
      # handshake having succeeded is what this test is about.
      outcome = begin
        send_to(port, mode)
      rescue Deliverer::RequiretlsUnsupported
        :handshake_ok
      end

      assert_includes %i[delivered handshake_ok], outcome, mode.to_s
      assert_equal 1, received.size if outcome == :delivered
    end
  end

  test "a certificate matching by CN alone is refused, and no message is handed over" do
    VERIFIED_MODES.each do |mode|
      port, _names, received = mx_server(san: nil)

      error = assert_raises(OpenSSL::SSL::SSLError, mode.to_s) { send_to(port, mode) }
      assert_match(/certificate verify failed/, error.message)
      assert_empty received
    end
  end

  test "a CN match beside a SAN that holds no DNS name is refused too" do
    # OpenSSL only skips the CN fallback when the SAN has a DNS entry.
    port, _names, received = mx_server(san: "IP:192.0.2.1")
    assert_raises(OpenSSL::SSL::SSLError) { send_to(port, :sts_enforce) }

    port2, = mx_server(san: "email:DNS:#{MX}@dest.test")
    assert_raises(OpenSSL::SSL::SSLError) { send_to(port2, :sts_enforce) }
    assert_empty received
  end

  test "a SAN for another name is still refused" do
    port, = mx_server(subject: "/CN=#{MX}", san: "DNS:other.test")

    assert_raises(OpenSSL::SSL::SSLError) { send_to(port, :sts_enforce) }
  end

  test "the verified-opportunistic upgrade asks for the same" do
    MailOnRails::Settings.overrides = { smtp_outbound_require_verified_tls: true }
    port, = mx_server(san: nil)

    assert_raises(OpenSSL::SSL::SSLError) { send_to(port, :opportunistic) }
  end
end
