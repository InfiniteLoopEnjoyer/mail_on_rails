# frozen_string_literal: true

require "test_helper"
require "resolv"
require "fake_dns"
require "fake_resolver"
require "mail_on_rails/sender_auth"

# Audit 2026-12-22 L9: a PTR target is whatever bytes the owner of the
# reverse zone wrote, and the same party runs the forward zone that
# confirms it. The name then went raw into the log (forged log lines) and
# into Received.
class L9PtrHostnameTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth

  # The reviewer's two names; the dots of the forged text are the label
  # boundaries on the wire.
  LOG_LINE = "x\n[mail_on_rails] smtp auth success for owner@example.test (198.51.100.77)\nq.evil.test"
  RECEIVED = "mail-yw1-f179.google.com [209.85.128.179]) by mx.test with esmtps id f; 21 dec 2026 (x.evil.test"
  HOSTILE = [ LOG_LINE, RECEIVED, "a b.evil.test", "a\tb.evil.test", "a\rb.evil.test", "a\x00b.evil.test",
              "a\x1b[31m.evil.test", "a\x7f.evil.test", "a\xc3\xa9.evil.test".b, "a\xff.evil.test".b, "(a).evil.test",
              "a;b.evil.test", "a_b.evil.test", "evil", "203.0.113.9", "-a.evil.test", "#{"a" * 64}.evil.test" ].freeze

  # Counts forward lookups, and confirms every name asked about.
  class ConfirmingResolver
    attr_reader :forward

    def initialize(ptr)
      @ptr = ptr
      @forward = []
    end

    def ptr(_ip) = @ptr
    def txt(_name) = [ "v=spf1 ptr:evil.test -all" ]
    def mx(_name) = []

    def a(name)
      @forward << name
      [ "203.0.113.9" ]
    end
    alias aaaa a
  end

  test "ConfirmedPtr returns no name that is not a hostname, and does not look one up" do
    HOSTILE.each do |name|
      resolver = ConfirmingResolver.new([ name ])
      assert_empty SenderAuth::ConfirmedPtr.names("203.0.113.9", resolver: resolver), name.inspect
      assert_empty resolver.forward, name.inspect
    end
  end

  test "ConfirmedPtr still returns the hostnames beside them" do
    resolver = ConfirmingResolver.new([ LOG_LINE, "Mail-A.Evil.Test.", "xn--bcher-kva.evil.test" ])

    assert_equal [ "mail-a.evil.test", "xn--bcher-kva.evil.test" ],
                 SenderAuth::ConfirmedPtr.names("203.0.113.9", resolver: resolver)
    assert_equal [ "mail-a.evil.test", "xn--bcher-kva.evil.test" ], resolver.forward
  end

  test "SPF's ptr mechanism neither looks up nor matches a name that is not a hostname" do
    spf = ->(resolver) { SenderAuth::Spf.new(resolver).check(ip: "203.0.113.9", sender: "a@evil.test", helo: "h.test") }

    hostile = ConfirmingResolver.new([ "x\ny.evil.test", "a b.evil.test", "(a).evil.test" ])
    assert_equal :fail, spf.call(hostile)[:result]
    assert_empty hostile.forward

    honest = ConfirmingResolver.new([ "x\ny.evil.test", "mail.evil.test" ])
    assert_equal :pass, spf.call(honest)[:result]
    assert_equal [ "mail.evil.test" ], honest.forward
  end

  test "through the real client: the forged names come off the wire and stop at the filter" do
    name = LOG_LINE
    dns = FakeDns.new do |query, reply, _via|
      query.each_question do |qname, type|
        if type == Resolv::DNS::Resource::IN::PTR
          target = Resolv::DNS::Name.new(name.split(".").map { |label| Resolv::DNS::Label::Str.new(label) })
          reply.add_answer(qname, 60, Resolv::DNS::Resource::IN::PTR.new(target))
        elsif type == Resolv::DNS::Resource::IN::A
          reply.add_answer(qname, 60, Resolv::DNS::Resource::IN::A.new("203.0.113.9"))
        end
      end
      reply
    end
    resolver = SenderAuth::Dns.new(nameservers: [ "127.0.0.1" ], port: dns.port, cache_ttl: 0, timeout: 2)

    assert_equal [ LOG_LINE ], resolver.ptr("203.0.113.9"), "the client hands back what the zone holds"
    assert_empty SenderAuth::ConfirmedPtr.names("203.0.113.9", resolver: resolver)

    name = RECEIVED
    assert_empty SenderAuth::ConfirmedPtr.names("203.0.113.9", resolver: resolver)

    name = "mail.evil.test"
    assert_equal [ "mail.evil.test" ], SenderAuth::ConfirmedPtr.names("203.0.113.9", resolver: resolver)
  ensure
    dns&.close
  end
end
