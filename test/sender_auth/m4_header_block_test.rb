# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"
require "raw_signer"

# Audit 2026-12-22 M4: the SMTP edge caps the header block as HeaderField
# cuts it, where a message that opens with CRLF has no header at all. The
# From reader and the DKIM and ARC verifiers cut at the first CRLF CRLF
# instead, so behind one leading blank line they read up to the whole
# message as header - the cap bypassed for exactly the parsers it protects.
class M4HeaderBlockTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth
  FromHeader = SenderAuth::FromHeader
  HeaderField = MailOnRails::HeaderField
  KEY = OpenSSL::PKey::RSA.new(2048)

  MESSAGE = "From: alice@example.test\r\nTo: bob@example.org\r\nSubject: hi\r\n" \
            "Date: Fri, 10 Jul 2026 12:00:00 +0000\r\n\r\nbody\r\n"

  def resolver
    FakeResolver.new(txt: { "s._domainkey.example.test" => [ RawSigner.key_record(KEY) ] })
  end

  def signed
    RawSigner.sign(MESSAGE, domain: "example.test", selector: "s", key: KEY)
  end

  test "a From behind a leading blank line is no From" do
    assert_equal "example.test", FromHeader.domain(MESSAGE)
    assert_nil FromHeader.domain("\r\n#{MESSAGE}")
    assert_nil FromHeader.addresses("\r\n#{MESSAGE}")
    assert_nil FromHeader.addresses("\r\n#{MESSAGE}", field: "to")
    assert_nil SenderAuth.from_domain("\n#{MESSAGE.gsub("\r\n", "\n")}"), "bare LF as well"
    assert_empty FromHeader.unfolded_headers("\r\n#{MESSAGE}")
  end

  test "signatures behind a leading blank line are not signatures" do
    assert_equal [ :pass ], SenderAuth::Dkim.new(resolver).verify(signed).map { |r| r[:result] }
    assert_empty SenderAuth::Dkim.new(resolver).verify("\r\n#{signed}")

    arc = "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=lists.test; s=s; b=AAAA\r\n"
    assert_equal :permerror, SenderAuth::Arc.new(resolver).evaluate(arc + MESSAGE)[:result]
    assert_equal :none, SenderAuth::Arc.new(resolver).evaluate("\r\n#{arc}#{MESSAGE}")[:result]
  end

  test "megabytes of fields behind a leading blank line are body to every scanner" do
    # The reviewer's shape: the byte cap sees an empty block.
    hostile = "\r\n#{"x:\r\n" * 500_000}#{signed}".b
    assert_equal 0, HeaderField.block(hostile).bytesize

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = SenderAuth.verify(ip: "203.0.113.9", helo: "mx.attacker.test", mail_from: "a@attacker.test",
                               data: hostile, resolver: resolver)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_nil FromHeader.domain(hostile)
    assert_empty result.dkim
    assert_equal :none, result.arc[:result]
    assert_equal :permerror, result.dmarc[:result]
    assert_operator elapsed, :<, 2
  end

  test "the From reader sees exactly the fields HeaderField cuts" do
    [
      MESSAGE,
      MESSAGE.gsub("\r\n", "\n"),
      "From: a@b.test\r\nSubject: folded\r\n here\r\n\r\nFrom: body@evil.test\r\n",
      "From: a@b.test\r\n",
      "From: a@b.test",
      "no colon line\r\nFrom: a@b.test\r\n\r\n",
      "\r\n",
      ""
    ].each do |data|
      canonical = data.gsub(/(?<!\r)\n/, "\r\n")
      assert_equal HeaderField.fields(canonical).map { |f| f.gsub("\r\n", "") }, FromHeader.unfolded_headers(data),
                   data.inspect
      assert_equal HeaderField.count(canonical), FromHeader.unfolded_headers(data).size
    end
  end

  test "the fields come back in the encoding the message came in" do
    utf8 = "From: \u00fcser@example.test\r\n\r\n"
    assert_equal Encoding::UTF_8, FromHeader.unfolded_headers(utf8).first.encoding
    assert_equal [ "\u00fcser@example.test" ], FromHeader.addresses(utf8)
    assert_equal Encoding::BINARY, FromHeader.unfolded_headers(utf8.b).first.encoding
    assert_equal "example.test", FromHeader.domain(utf8.b)
  end

  test "bytes that are not UTF-8, anywhere in the message, do not raise out of the From reader" do
    broken = "Subject: \xff\xfe\r\nFrom: alice@example.test\r\n\r\n\xff body\r\n"
    assert_equal "example.test", FromHeader.domain(broken)
    assert_equal "example.test", FromHeader.domain(broken.b)
  end
end
