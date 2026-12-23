# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"
require "raw_signer"
require File.expand_path("../../app/models/mail_on_rails/arc_sealer", __dir__)

# Audit 2026-12-22 H3: relaxed body canonicalization built one String per
# line, once per signature and again for ARC. Twelve MiB of newlines on
# the wire was 1.8 GB resident and twelve seconds of CPU per signature.
class H3DkimBodyCanonTest < Minitest::Test
  SenderAuth = MailOnRails::SenderAuth
  Dkim = SenderAuth::Dkim
  KEY = OpenSSL::PKey::RSA.new(2048)

  # The implementation this one replaced, kept as the reference: on any
  # body the two must agree byte for byte.
  def old_canonicalize_body(body, mode)
    case mode
    when "simple"
      body.empty? ? "\r\n" : body.sub(/(\r\n)+\z/, "") + "\r\n"
    when "relaxed"
      lines = body.split("\r\n", -1).map { |l| l.gsub(/[ \t]+/, " ").sub(/ \z/, "") }
      lines.pop while lines.any? && lines.last.empty?
      lines.empty? ? "" : lines.join("\r\n") + "\r\n"
    end
  end

  def canonicalize_body(body, mode)
    Dkim.new(FakeResolver.new).send(:canonicalize_body, body, mode)
  end

  def assert_same_canonical_form(body, note = nil)
    %w[simple relaxed].each do |mode|
      expected = old_canonicalize_body(body, mode)
      actual = canonicalize_body(body, mode)
      next if expected == actual

      flunk "#{mode} differs#{" (#{note})" if note} on #{body.bytesize} bytes: " \
            "#{body[0, 60].inspect}...#{body[-60..].inspect}"
    end
  end

  test "hand-picked bodies canonicalize as before" do
    [
      "", " ", "\t", "\r\n", "\r\n\r\n", " \r\n", "\r\n ", "a", "a ", "a\r\n", "a \r\n", "a\r\n\r\n\r\n",
      "a  \t b\r\n", " a\r\n", "a\r\n b", "a\r\n \r\n", "a \r\n \t \r\n\r\n", "a \r", "a \r\r\n", "\r", "\r\r\n",
      "\r\r\n\r\n", "a\r\n\r", "a\r\n\r\n\r", "a\n", "a \n", "\n\r\n", "a\r\n\n\r\n", "a\0 \r\n", "\xff \t\xfe\r\n \r\n",
      "a\r\n.\r\n", "tab\there\r\n", "trailing tabs\t\t\r\nnext\r\n"
    ].each { |body| assert_same_canonical_form(body.b) }
  end

  test "runs of CRLF around the block size canonicalize as before" do
    block = Dkim::CRLF_BLOCK.bytesize / 2
    [ 1, 2, block - 1, block, block + 1, 2 * block, 2 * block + 1, 3 * block - 1 ].each do |count|
      run = "\r\n" * count
      [ "", "a", "a ", " ", "a\r", "\r", "a\n", "a\r\n " ].each do |before|
        assert_same_canonical_form((before + run).b, "#{before.inspect} + #{count} CRLF")
        assert_same_canonical_form((before + run + " ").b, "#{before.inspect} + #{count} CRLF + SP")
      end
    end
  end

  # Bounded property test. Small alphabet, so every interesting neighbour
  # (WSP before CRLF, lone CR, bare LF, NUL, 8-bit) turns up constantly.
  test "random bodies canonicalize exactly as the previous implementation did" do
    seed = Integer(ENV.fetch("H3_SEED", Random.new_seed % 1_000_000))
    random = Random.new(seed)
    pieces = [ " ", " ", "\t", "\r\n", "\r\n", "\r\n", "\r", "\n", "a", "bc", "\0", "\xE9".b, ".", " \r\n", "\r\n\r\n" ]

    3000.times do
      body = Array.new(random.rand(0..40)) { pieces[random.rand(pieces.size)] }.join.b
      assert_same_canonical_form(body, "seed #{seed}")
    end
  end

  test "RawMessage splits a message where HeaderField says the header ends" do
    message = SenderAuth::RawMessage.new("From: a@b.test\nSubject: x\n y\nFROM : c@d.test\n\nbody\n\nmore\n")
    assert_equal [ "From: a@b.test", "Subject: x\r\n y", "FROM : c@d.test" ], message.headers
    assert_equal "body\r\n\r\nmore\r\n", message.body
    assert_equal [ 0, 2 ], message.indices("from")
    assert_equal [ 1 ], message.indices("SUBJECT")
    assert_empty message.indices("to")
    assert_equal Encoding::BINARY, message.body.encoding

    no_body = SenderAuth::RawMessage.new("From: a@b.test\r\n")
    assert_equal [ "From: a@b.test" ], no_body.headers
    assert_equal "", no_body.body

    assert_same message, SenderAuth::RawMessage.wrap(message)
  end

  # -- cost -------------------------------------------------------------------

  HEADER = "From: alice@example.test\r\nTo: bob@example.org\r\nSubject: hi\r\n" \
           "Date: Fri, 10 Jul 2026 12:00:00 +0000\r\n"

  def resolver
    FakeResolver.new(txt: { "s._domainkey.example.test" => [ RawSigner.key_record(KEY) ],
                            "rail._domainkey.example.test" => [ RawSigner.key_record(KEY) ] })
  end

  def signed(body, signatures:, canonical_body: nil)
    message = "#{HEADER}\r\n#{body}"
    signatures.times do
      message = RawSigner.sign(message, domain: "example.test", selector: "s", key: KEY,
                               canonical_body: canonical_body)
    end
    message
  end

  # Counts canonicalize_body runs (DKIM and ARC share the method).
  def counting_canonicalizations
    modes = []
    counter = Module.new do
      define_method(:canonicalize_body) do |body, mode|
        modes << mode
        super(body, mode)
      end
      private :canonicalize_body
    end
    Dkim.prepend(counter)
    yield
    modes
  ensure
    counter.send(:remove_method, :canonicalize_body)
  end

  test "a body of nothing but newlines under five relaxed signatures costs no per-line objects" do
    lines = 2_000_000
    message = signed("\r\n" * lines, signatures: Dkim::MAX_SIGNATURES, canonical_body: "").b

    GC.start
    allocated = GC.stat(:total_allocated_objects)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    results = Dkim.new(resolver).verify(message)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    allocated = GC.stat(:total_allocated_objects) - allocated

    assert_equal [ :pass ] * Dkim::MAX_SIGNATURES, results.map { |r| r[:result] }
    # Was two Strings per line per signature: twenty million here.
    assert_operator allocated, :<, 50_000
    assert_operator elapsed, :<, 5
  end

  test "lines of trailing whitespace cost no per-line objects either" do
    lines = 500_000
    canonical = ("x\r\n\r\n" * lines).delete_suffix("\r\n")
    message = signed("x \t \r\n \r\n" * lines, signatures: 1, canonical_body: canonical).b

    GC.start
    allocated = GC.stat(:total_allocated_objects)
    results = Dkim.new(resolver).verify(message)
    allocated = GC.stat(:total_allocated_objects) - allocated

    assert_equal [ :pass ], results.map { |r| r[:result] }
    assert_operator allocated, :<, 50_000
  end

  test "the body is canonicalized once for all DKIM signatures and the ARC set" do
    sealed = MailOnRails::ArcSealer.seal(signed("one\r\ntwo \r\n\r\n", signatures: 3),
                                         auth_results: "example.test; dmarc=pass", domain: "example.test",
                                         selector: "rail", private_key: KEY)
    result = nil
    modes = counting_canonicalizations do
      result = SenderAuth.verify(ip: "203.0.113.9", helo: "mx.example.test", mail_from: "alice@example.test",
                                 data: sealed, resolver: resolver)
    end

    assert_equal %i[pass pass pass], result.dkim.map { |r| r[:result] }
    assert_equal :pass, result.arc[:result], result.arc.inspect
    assert_equal [ "relaxed" ], modes
  end

  test "each canonicalization in use is computed once" do
    message = signed("one\r\n", signatures: 2)
    simple = message.sub("c=relaxed/relaxed", "c=relaxed/simple")
    modes = counting_canonicalizations { Dkim.new(resolver).verify(simple) }

    assert_equal %w[relaxed simple], modes.sort
  end
end
