# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"
require File.expand_path("../../app/models/mail_on_rails/arc_sealer", __dir__)

# Audit 2026-12-22 L10: with smtp_arc_trusted_sealers set, a DMARC reject
# was overridden for any intact chain whose newest sealer is listed. What
# that sealer recorded about the message was never read: a list that seals
# the spoofs it relays, with dmarc=fail in the same seal, vouched for them.
class L10ArcOverrideTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth
  KEY = OpenSSL::PKey::RSA.new(2048)

  SPOOF = "From: CEO <ceo@bank.test>\r\nTo: user@example.test\r\nSubject: urgent wire\r\n" \
          "Message-ID: <1@x>\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\npay now\r\n"

  def setup
    MailOnRails::Settings.overrides = { smtp_arc_trusted_sealers: [ "lists.test" ] }
  end

  def teardown
    MailOnRails::Settings.reset!
  end

  def resolver
    FakeResolver.new(txt: {
      "bank.test" => [ "v=spf1 -all" ], "_dmarc.bank.test" => [ "v=DMARC1; p=reject" ],
      "evil.test" => [ "v=spf1 ip4:203.0.113.9 -all" ],
      "sel._domainkey.lists.test" => [ "v=DKIM1; k=rsa; p=#{[ KEY.public_to_der ].pack("m0")}" ]
    })
  end

  def seal(auth_results, message: SPOOF, sealer: MailOnRails::ArcSealer, **options)
    sealer.seal(message, auth_results: auth_results, domain: "lists.test", selector: "sel", private_key: KEY, **options)
  end

  def verify(message)
    SenderAuth.verify(ip: "203.0.113.9", helo: "evil.test", mail_from: "a@evil.test", data: message, resolver: resolver)
  end

  # The chain is intact and the sealer is trusted in every case below;
  # only what the sealer recorded differs.
  def overridden?(auth_results)
    verdict = verify(seal(auth_results))
    assert_equal :pass, verdict.arc[:result], verdict.arc.inspect
    assert_equal "lists.test", verdict.arc_sealer
    assert verdict.dmarc_reject?
    verdict.arc_trusted_pass?
  end

  test "the reviewer's message: the trusted sealer itself recorded dmarc=fail, and the reject stands" do
    assert_not overridden?("lists.test; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail header.from=bank.test")
  end

  test "a sealer that recorded dmarc=pass for this From domain overrides the reject" do
    assert overridden?("lists.test; spf=pass smtp.mailfrom=bank.test; dkim=pass header.d=bank.test; " \
                       "dmarc=pass header.from=bank.test")
    assert overridden?("lists.test; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=bank.test; arc=none")
    assert overridden?("lists.test 1; spf=pass (lists.test: domain of x@bank.test designates 198.51.100.7 as " \
                       "permitted sender) smtp.mailfrom=x@bank.test; DMARC=Pass action=none header.from=BANK.test")
  end

  test "dmarc=pass for some other domain, or for none, is not this message's pass" do
    assert_not overridden?("lists.test; dmarc=pass header.from=evil.test")
    assert_not overridden?("lists.test; dmarc=pass header.from=sub.bank.test")
    assert_not overridden?("lists.test; dmarc=pass")
    assert_not overridden?("lists.test; dmarc=pass header.d=bank.test smtp.mailfrom=bank.test")
    assert_not overridden?("lists.test; spf=pass smtp.mailfrom=bank.test; dkim=pass header.d=bank.test")
    assert_not overridden?("lists.test; dmarc=none header.from=bank.test")
    assert_not overridden?("lists.test; dmarc=passed header.from=bank.test")
    assert_not overridden?("lists.test; x-dmarc=pass header.from=bank.test")
  end

  # The AAR is the sealer's, but half its words are the message's: an
  # address, a signing domain, a comment quoting either.
  test "text the message can put into the sealer's results does not read as a pass" do
    # A second result, however it got there.
    assert_not overridden?("lists.test; dmarc=fail header.from=bank.test; dmarc=pass header.from=bank.test")
    assert_not overridden?("lists.test; spf=fail smtp.mailfrom=x; dmarc=pass header.from=bank.test;@evil.test; " \
                           "dmarc=fail header.from=bank.test")
    # Inside a comment or a quoted string it is not a result at all.
    assert_not overridden?("lists.test; spf=fail (sender x; dmarc=pass header.from=bank.test) smtp.mailfrom=evil.test")
    assert_not overridden?("lists.test; spf=fail smtp.mailfrom=\"x; dmarc=pass header.from=bank.test\"@evil.test")
    assert_not overridden?("lists.test; dmarc=fail (was; dmarc=pass header.from=bank.test) header.from=bank.test")
    # Quoting inside the result itself, or a second header.from.
    assert_not overridden?("lists.test; dmarc=pass header.from=\"bank.test\"")
    assert_not overridden?("lists.test; dmarc=pass reason=\"x header.from=bank.test\"")
    assert_not overridden?("lists.test; dmarc=pass header.from=evil.test header.from=bank.test")
    assert_not overridden?("lists.test; dmarc=pass header.from=bank.test(x")
    assert_not overridden?("lists.test; dmarc=pass header.from=bank.test \"open")
    # The authserv-id is not a result.
    assert_not overridden?("dmarc=pass header.from=bank.test")
    assert_not overridden?("dmarc=pass header.from=bank.test; spf=fail")
  end

  test "a message signature that leaves From unsigned vouches for no From" do
    unsigned_from = Class.new(MailOnRails::ArcSealer) do
      private

      def signed_header_names(headers) = super.reject { |name| name.casecmp?("from") }
    end
    verdict = verify(seal("lists.test; dmarc=pass header.from=bank.test", sealer: unsigned_from))

    assert_equal :pass, verdict.arc[:result], verdict.arc.inspect
    assert_equal false, verdict.arc[:from_signed]
    assert_equal "bank.test", verdict.arc[:dmarc_pass_for]
    assert_not verdict.arc_trusted_pass?
  end

  test "it is the newest set that counts: an older dmarc=pass under a trusted sealer's dmarc=fail is no override" do
    first = MailOnRails::ArcSealer.seal(SPOOF, auth_results: "lists.test; dmarc=pass header.from=bank.test",
                                               domain: "lists.test", selector: "sel", private_key: KEY)
    second = seal("lists.test; arc=pass; dmarc=fail header.from=bank.test", message: first, chain: :pass)
    verdict = verify(second)

    assert_equal :pass, verdict.arc[:result], verdict.arc.inspect
    assert_nil verdict.arc[:dmarc_pass_for]
    assert_not verdict.arc_trusted_pass?
  end

  test "an untrusted sealer's dmarc=pass changes nothing" do
    MailOnRails::Settings.overrides = { smtp_arc_trusted_sealers: [ "other.test" ] }
    assert_not overridden?("lists.test; dmarc=pass header.from=bank.test")
  end

  test "an internationalized From domain is compared in the form DMARC was evaluated in" do
    result = SenderAuth::Result.new(
      spf: { result: :fail }, dkim: [], dmarc: { result: :fail, policy: :reject, from_domain: "xn--bcher-kva.test" },
      arc: { result: :pass, sealer: "lists.test", from_signed: true, dmarc_pass_for: "xn--bcher-kva.test" }
    )
    assert result.arc_trusted_pass?

    aar = "ARC-Authentication-Results: i=1; lists.test; dmarc=pass header.from=b\u00fccher.test"
    assert_equal "xn--bcher-kva.test", SenderAuth::Arc.new(resolver).send(:dmarc_pass_for, aar)
  end
end
