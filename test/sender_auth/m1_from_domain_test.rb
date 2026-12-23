# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"

# Audit 2026-12-22 M1: FromHeader accepted as the From domain anything
# without whitespace or a few specials. DMARC was then evaluated for names
# that are no domain ("bank.test(x)", "=?utf-8?q?bank.test?="), found no
# policy, and the message was accepted - while the Mail gem strips the
# comment or decodes the word and shows the reader ceo@bank.test.
class M1FromDomainTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth
  FromHeader = SenderAuth::FromHeader
  Idn = MailOnRails::Idn

  def mail_with(from)
    "Received: from x by y; Tue, 22 Dec 2026 10:00:00 +0000\r\n#{from}\r\nTo: owner@hosted.test\r\n" \
      "Subject: wire\r\n\r\nbody\r\n".b
  end

  def domain(from) = FromHeader.domain(mail_with(from))

  # The shapes the two reviewers got through a real MX session.
  SPOOFS = [
    "From: ceo@=?utf-8?q?bank.test?=",
    "From: Boss <ceo@=?utf-8?q?bank.test?=>",
    "From: ceo@bank.=?utf-8?q?test?=",
    "From: =?utf-8?q?ceo?=@=?utf-8?b?YmFuay50ZXN0?=",
    "From: =?utf-8?q?ceo?=@bank.test",
    "From: CEO <ceo@bank.test\u00A0>"
  ].freeze

  test "an encoded-word anywhere in the addr-spec, or an NBSP after the domain, is no From domain" do
    SPOOFS.each { |from| assert_nil domain(from), from }
  end

  test "a comment inside the angle-addr is stripped, as for a bare mailbox" do
    assert_equal "bank.test", domain("From: CEO <ceo@bank.test(x)>")
    assert_equal "bank.test", domain("From: CEO <ceo@(x)bank.test>")
    assert_equal "bank.test", domain("From: CEO <ceo(x)@bank.test>")
    assert_equal "bank.test", domain("From: CEO <ceo@bank.test (the \"real\" one)>")
    assert_equal "bank.test", domain("From: ceo@bank.test(x)")
    # A comment cannot smuggle the @ the domain is read from.
    assert_equal "bank.test", domain("From: CEO <ceo@bank.test(@evil.test)>")
    assert_equal "bank.test", domain("From: CEO <ceo(@evil.test)@bank.test>")
  end

  test "every one of those shapes is now rejected under the spoofed domain's p=reject" do
    resolver = FakeResolver.new(txt: { "_dmarc.bank.test" => [ "v=DMARC1; p=reject" ] })
    [ "From: ceo@bank.test", "From: CEO <ceo@bank.test(x)>", "From: CEO <ceo@(x)bank.test>",
      "From: CEO <ceo@BANK.test>", "From: CEO <ceo@bank\u200B.test>", "From: CEO <ceo@\uFF42ank.test>" ].each do |from|
      verdict = SenderAuth.verify(ip: "203.0.113.9", helo: "mx.evil.test", mail_from: "x@evil.test",
                                  data: mail_with(from), resolver: resolver)
      assert_equal "bank.test", verdict.from_domain, from
      assert verdict.dmarc_reject?, from
    end

    # The rest have no single From domain: 550 at the edge before any DNS.
    SPOOFS.each do |from|
      verdict = SenderAuth.verify(ip: "203.0.113.9", helo: "mx.evil.test", mail_from: "x@evil.test",
                                  data: mail_with(from), resolver: resolver)
      assert_equal :permerror, verdict.dmarc[:result], from
      assert_nil verdict.from_domain, from
    end
  end

  test "the domain comes back as DNS is asked for it: lowercase A-labels" do
    assert_equal "example.co.uk", domain("From: a@Example.CO.uk")
    assert_equal "xn--bcher-kva.test", domain("From: a@b\u00fccher.test")
    assert_equal "xn--bcher-kva.test", domain("From: a@B\u00dcCHER.test")
    assert_equal "xn--bcher-kva.test", domain("From: a@xn--bcher-kva.test")
    assert_equal "a-b.c1.test", domain("From: a@a-b.c1.test")
    # IDNA maps these to the name the reader sees.
    assert_equal "bank.test", domain("From: a@bank\u200B.test")
    assert_equal "bank.test", domain("From: a@bank\u3002test")
    assert_equal Encoding::UTF_8, domain("From: a@b\u00fccher.test").encoding
    assert domain("From: a@b\u00fccher.test").ascii_only?
  end

  test "anything that is not hostname syntax is nil" do
    [
      "a@localhost", "a@test", "a@[192.0.2.1]", "a@192.0.2.1", "a@example.test.", "a@.example.test",
      "a@example..test", "a@-example.test", "a@example-.test", "a@exa_mple.test", "a@example.test:25",
      "a@exa mple.test", "<a @ example.test>", "a@example.test\x7f", "a@example.test\e[0m", "a@example.\x00test",
      "a@example.test\xff", "a@\xc3.test", "a@#{"a" * 64}.test", "a@#{(("a" * 60) + ".") * 5}test", "a@", "a@.",
      "a@example.test/x", "a@example.test\\", "a@exam\\ple.test", "a@'example.test'", "a@example.test%0a"
    ].each { |address| assert_nil domain("From: #{address}"), address.inspect }

    assert_equal "#{"a" * 63}.test", domain("From: a@#{"a" * 63}.test")
  end

  test "the submission-side reading is unchanged, except that an encoded-word is unparseable" do
    addresses = ->(from) { FromHeader.addresses(mail_with(from)) }

    assert_equal [ "user@example.test" ], addresses.call("From: User <USER@Example.TEST>")
    # A comment inside the angle-addr still makes it a different address
    # (no new acceptance on 465/587); a bare mailbox loses it as before.
    assert_equal [ "user@example.test(x)" ], addresses.call("From: User <user@example.test(x)>")
    assert_equal [ "user@example.test" ], addresses.call("From: user@example.test(x)")
    assert_equal [ nil ], addresses.call("From: =?utf-8?q?user?=@example.test")
    assert_equal [ nil ], addresses.call("From: User <user@=?utf-8?q?example.test?=>")
    assert_equal [ "user@example.test" ], addresses.call("From: =?utf-8?q?User?= <user@example.test>")
    # Not held to hostname syntax: the comparison with the login's own
    # addresses is exact, so nothing junk can equal one.
    assert_equal [ "user@exa_mple.test" ], addresses.call("From: user@exa_mple.test")
  end

  test "Idn.hostname? is LDH labels and nothing else" do
    %w[example.test mail-yw1-f179.example.test a.b.c.d.test xn--bcher-kva.test 1a.2b.test EXAMPLE.Test
       example.test.].each { |name| assert Idn.hostname?(name), name }

    [ "", ".", "test", "example", "exa_mple.test", "-a.test", "a-.test", "a..test", ".a.test", "a.test..",
      "192.0.2.1", "a.123", "a b.test", "a.test ", "a.test\n", "a.test\r\nx", "x\nsmtp auth success.test",
      "a.test)", "(a.test", "a;b.test", "b\u00fccher.test", "a.test\x00", "\xff.test".b, "#{"a" * 64}.test",
      "#{(("a" * 60) + ".") * 5}test", nil, :"a b" ].each { |name| assert_not Idn.hostname?(name), name.inspect }

    assert Idn.hostname?("#{(("a" * 60) + ".") * 4}test"), "249 octets"
  end

  test "Idn.hostname converts, lowercases, drops the trailing dot, or answers nil" do
    assert_equal "example.test", Idn.hostname("Example.TEST.")
    assert_equal "xn--bcher-kva.test", Idn.hostname("b\u00fccher.test")
    assert_equal "xn--bcher-kva.test", Idn.hostname("b\u00fccher.test".b)
    assert_nil Idn.hostname("bank.test\u00A0")
    assert_nil Idn.hostname("\xff\xfe.test".b)
    assert_nil Idn.hostname("bank.test(x)")
    assert_nil Idn.hostname(nil)
  end
end
