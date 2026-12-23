# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"
require "raw_signer"

# Audit 2026-12-22 H2: the cost of verifying one message was (names in h=)
# x (header fields) per signature, with no wall-clock limit anywhere. A
# 22 KiB message held a session thread for ten seconds and the largest
# header the edge accepts for hours.
class H2DkimHeaderIndexTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth
  Dkim = SenderAuth::Dkim
  Deadline = SenderAuth::Deadline
  KEY = OpenSSL::PKey::RSA.new(2048)

  MESSAGE = "From: alice@example.test\r\n" \
            "To: bob@example.org\r\n" \
            "Subject: one\r\n" \
            "Subject: two\r\n" \
            "Date: Fri, 10 Jul 2026 12:00:00 +0000\r\n" \
            "\r\n" \
            "A test body.\r\n"

  def resolver(extra = {})
    FakeResolver.new(txt: { "s._domainkey.example.test" => [ RawSigner.key_record(KEY) ] }.merge(extra))
  end

  def sign(message = MESSAGE, **options)
    RawSigner.sign(message, domain: "example.test", selector: "s", key: KEY, **options)
  end

  # The reviewer's message: +names+ distinct names in h=, +fields+ header
  # fields, a body hash that is the sender's own (so the bh= check is no
  # gate), no DNS needed to reach the header scan.
  def hostile(names:, fields:, signatures: 1)
    body = "hi\r\n"
    bh = [ OpenSSL::Digest::SHA256.digest(body) ].pack("m0")
    h = ([ "from" ] + (1...names).map { |i| "n#{i.to_s(36)}" }).join(":")
    signature = "DKIM-Signature: v=1; a=rsa-sha256; d=evil.test; s=s; bh=#{bh}; b=AAAA;\r\n h=#{h}\r\n"
    "From: a@evil.test\r\n#{signature * signatures}#{"x:\r\n" * fields}\r\n#{body}"
  end

  # Counts HeaderField.name calls made while the block runs.
  def counting_name_reads
    calls = 0
    counter = Module.new do
      define_method(:name) do |field|
        calls += 1
        super(field)
      end
    end
    MailOnRails::HeaderField.singleton_class.prepend(counter)
    yield
    calls
  ensure
    counter.send(:remove_method, :name)
  end

  test "the header is read once, however many names the signatures list" do
    fields = 20_000
    raw = hostile(names: Dkim::MAX_SIGNED_HEADERS, fields: fields, signatures: Dkim::MAX_SIGNATURES)

    results = nil
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    reads = counting_name_reads { results = Dkim.new(FakeResolver.new).verify(raw) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_equal Dkim::MAX_SIGNATURES, results.size
    # Past the header scan and on to the key lookup, for every signature.
    assert_equal [ "no key record" ], results.map { |r| r[:detail] }.uniq
    # Was names x fields per signature: 128 x 20,006 x 5 = 12.8 million.
    assert_operator reads, :<=, 2 * (fields + 10), "the header was scanned once per signed name"
    assert_operator elapsed, :<, 5
  end

  test "h= over the cap is permerror, and the cap itself is still verified" do
    over = Dkim.new(FakeResolver.new).verify(hostile(names: Dkim::MAX_SIGNED_HEADERS + 1, fields: 3)).first
    assert_equal :permerror, over[:result]
    assert_match(/h= names more than 128/, over[:detail])

    at = Dkim.new(FakeResolver.new).verify(hostile(names: Dkim::MAX_SIGNED_HEADERS, fields: 3)).first
    assert_equal "no key record", at[:detail]
  end

  test "the reviewer's 4,000 x 4,000 message is answered at once" do
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = Dkim.new(FakeResolver.new).verify(hostile(names: 4000, fields: 4000)).first

    assert_equal :permerror, result[:result]
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1
  end

  test "repeated names still select bottom-up, and a name with no field left signs nothing" do
    signed = sign(h: %w[from subject subject subject to])
    assert_equal :pass, Dkim.new(resolver).verify(signed).first[:result]

    # The oversigned third Subject is what stops one being added.
    added = signed.sub("To: bob", "Subject: zero\r\nTo: bob")
    assert_equal :fail, Dkim.new(resolver).verify(added).first[:result]

    swapped = signed.sub("Subject: one\r\nSubject: two", "Subject: two\r\nSubject: one")
    assert_equal :fail, Dkim.new(resolver).verify(swapped).first[:result]
  end

  test "h= names are case-insensitive: From:from is the last From and then the one above it" do
    assert_equal :pass, Dkim.new(resolver).verify(sign(h: %w[From from TO Subject])).first[:result]

    second_from = sign(h: %w[From from]).sub("To: bob", "From: mallory@example.test\r\nTo: bob")
    assert_equal :fail, Dkim.new(resolver).verify(second_from).first[:result]
  end

  test "a signature that lists DKIM-Signature covers the other one, never itself" do
    inner = sign(h: %w[from to])
    outer = RawSigner.sign(inner, domain: "example.test", selector: "s", key: KEY, h: %w[from dkim-signature])

    assert_equal %i[pass pass], Dkim.new(resolver).verify(outer).map { |r| r[:result] }
  end

  # -- the deadline -----------------------------------------------------------

  # A resolver whose lookups under +slow+ names take +cost+ seconds of the
  # fake clock: a nameserver the sender controls.
  class SlowResolver
    attr_reader :asked

    def initialize(inner, clock, slow:, cost:)
      @inner = inner
      @clock = clock
      @slow = slow
      @cost = cost
      @asked = []
    end

    %i[txt a aaaa mx ptr].each do |type|
      define_method(type) do |name|
        @asked << name.to_s
        @clock.advance(@cost) if name.to_s.end_with?(@slow)
        @inner.public_send(type, name)
      end
    end
  end

  class FakeClock
    def initialize = @now = 1000.0
    def call = @now
    def advance(seconds) = @now += seconds
  end

  REJECT = { "_dmarc.example.test" => [ "v=DMARC1; p=reject" ] }.freeze

  # +count+ signatures under +domain+ that get as far as the key lookup
  # (the body hash is right) and find no key there.
  def tarpit_signatures(domain, count)
    bh = [ OpenSSL::Digest::SHA256.digest("A test body.\r\n") ].pack("m0")
    (1..count).map do |i|
      "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=#{domain}; s=t#{i}; h=from; bh=#{bh}; b=AAAA\r\n"
    end.join
  end

  def verify(data, records, clock: nil, deadline: SenderAuth::VERIFY_SECONDS, mail_from: "bounce@attacker.test",
             slow: "attacker.test", cost: 30)
    clock ||= FakeClock.new
    @resolver = SlowResolver.new(resolver(records), clock, slow: slow, cost: cost)
    SenderAuth.verify(ip: "203.0.113.9", helo: "mx.attacker.test", mail_from: mail_from, data: data,
                      resolver: @resolver, deadline: deadline && Deadline.new(deadline, clock: clock))
  end

  test "an ordinary verification is inside the budget and says so" do
    result = verify(sign, REJECT, cost: 0)

    assert_equal :pass, result.dmarc[:result]
    assert_not result.deadline_exceeded?
  end

  test "a budget that is already gone is temperror throughout, never a raise" do
    result = verify(sign, REJECT, deadline: 0, mail_from: "alice@example.test")

    assert result.deadline_exceeded?
    assert_equal :temperror, result.spf[:result]
    assert_equal [ :temperror ], result.dkim.map { |r| r[:result] }
    assert_equal "verification deadline exceeded", result.dkim.first[:detail]
    assert_equal "example.test", result.dkim.first[:domain]
    # What the SMTP session tempfails on.
    assert result.temperror?
    assert_not result.dmarc_reject?
    # DMARC's own lookup is outside the budget; nothing else was asked.
    assert_equal [ "_dmarc.example.test" ], @resolver.asked
  end

  test "SPF stops at its share and leaves the signatures their time" do
    records = REJECT.merge("attacker.test" => [ "v=spf1 a:a.attacker.test a:b.attacker.test a:c.attacker.test -all" ])
    result = verify(sign, records)

    assert result.deadline_exceeded?
    assert_equal :temperror, result.spf[:result]
    # One lookup took the whole SPF share; the next was never sent.
    assert_equal 1, @resolver.asked.count { |name| name.end_with?("attacker.test") }
    assert_equal :pass, result.dkim.first[:result]
    assert_equal :pass, result.dmarc[:result]
  end

  test "time spent by another domain does not soften the From domain's p=reject" do
    # Two signatures of the sender's own domain on a tarpit nameserver, in
    # front of a worthless one naming the victim. In header order the
    # victim's signature would be out of time (temperror, "might have
    # passed"); it is verified first, fails, and the reject stands.
    forged = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.test; s=s; h=from; bh=AAAA; b=AAAA\r\n"
    result = verify(tarpit_signatures("attacker.test", 2) + forged + MESSAGE, REJECT)

    assert result.deadline_exceeded?
    # SPF's one lookup and the first key lookup were the 40 seconds.
    assert_equal %i[permerror temperror fail], result.dkim.map { |r| r[:result] }
    assert_equal %w[attacker.test attacker.test example.test], result.dkim.map { |r| r[:domain] }
    assert_equal :fail, result.dmarc[:result]
    assert result.dmarc_reject?
    assert_not result.temperror?
  end

  test "a From-domain signature that could not be reached in time is temperror for DMARC" do
    # The From domain's own nameserver is the slow one here: the first of
    # its signatures uses the budget up, the genuine one is not reached.
    result = verify(tarpit_signatures("example.test", 1) + sign, REJECT, slow: "_domainkey.example.test", cost: 50)

    assert result.deadline_exceeded?
    assert_equal %i[permerror temperror], result.dkim.map { |r| r[:result] }
    assert_equal "verification deadline exceeded", result.dkim.last[:detail]
    assert_equal :temperror, result.dmarc[:result]
    assert result.temperror?
  end

  test "ARC out of time is temperror, not a permerror from the catch-all" do
    arc = "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=lists.test; s=s; b=AAAA\r\n" \
          "ARC-Message-Signature: i=1; a=rsa-sha256; d=lists.test; s=s; h=from; bh=AAAA; b=AAAA\r\n" \
          "ARC-Authentication-Results: i=1; lists.test; dmarc=pass\r\n"
    expired = Deadline.new(0)
    verdict = SenderAuth::Arc.new(expired.guard(resolver), deadline: expired).evaluate(arc + MESSAGE)

    assert_equal :temperror, verdict[:result]
    assert_match(/verification deadline exceeded/, verdict[:detail])
    assert expired.tripped?
    assert_equal :none, SenderAuth::Arc.new(expired.guard(resolver), deadline: expired).evaluate(MESSAGE)[:result]
  end

  test "Deadline: no limit, a share, and a trip that reaches the whole" do
    clock = FakeClock.new
    assert_nil Deadline.new(nil, clock: clock).check!

    whole = Deadline.new(40, clock: clock)
    share = whole.within(20)
    clock.advance(19)
    assert_nil share.check!
    clock.advance(1)
    assert_raises(Deadline::Expired) { share.check! }
    assert share.tripped?
    assert whole.tripped?, "the share's trip is the whole verification's"
    assert_not whole.expired?

    late = whole.within(60)
    clock.advance(20)
    assert late.expired?, "a share never outlives the whole"

    # Running out the clock without refusing a step is not a trip.
    quiet = Deadline.new(1, clock: clock)
    clock.advance(5)
    assert quiet.expired?
    assert_not quiet.tripped?

    assert_kind_of SenderAuth::Dns::TempError, Deadline::Expired.new
    assert_raises(Deadline::Expired) { quiet.guard(resolver).txt("example.test") }
  end
end
