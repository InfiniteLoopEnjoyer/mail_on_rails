# frozen_string_literal: true

require_relative "test_helper"
require "mail"
require "stringio"
require "mail_on_rails/header_field"
require "mail_on_rails/idn"
require "mail_on_rails/outbound_data"
require "mail_on_rails/sender_auth/from_header"

# Audit 2026-12-22 M1: the edge evaluated DMARC for a From "domain" that
# was no domain ("bank.test(x)", "=?utf-8?q?bank.test?=") while the Mail
# gem - the mailroom, the stored from_address, the web UI - read the real
# one out of the same bytes.
#
# The property, kept from the reviewers' differential fuzzers (340,000
# cases found only that class): for a message the SMTP edge would let
# through, every address the Mail gem reports for From has the domain
# FromHeader evaluated. And for a submission: when FromHeader says every
# From and Sender address is the login's own, the Mail gem names no other.
#
# Bounded here; M1_FUZZ_N and M1_FUZZ_SEED widen or replay a run.
class M1FromDifferentialTest < Minitest::Test
  FromHeader = MailOnRails::SenderAuth::FromHeader
  HeaderField = MailOnRails::HeaderField
  Idn = MailOnRails::Idn

  CASES = Integer(ENV.fetch("M1_FUZZ_N", 4000))
  SEED = Integer(ENV.fetch("M1_FUZZ_SEED", Random.new_seed % 1_000_000))

  NAMES = [
    "From", "from", "FROM", "From ", "From\t", " From", "\tFrom", "Sender", "Subject", "X-A", "Resent-From",
    "From\xC2\xA0", "From\x80", "\xEF\xBB\xBFFrom", "Fr\r\n om", "From\r\n ", "From\r\n\t", "F", "", "From\v", "From\f",
    "From\0", "From\x1c", "From\x85", "Received", "DKIM-Signature", "From\r", "From\n"
  ].map(&:b).freeze
  SEPARATORS = [ ":", ":", ":", " :", ": ", ":\r\n ", "", "::", ":\t", ":\r\n\t" ].map(&:b).freeze
  TOKENS = [
    "a@evil.test", "<a@evil.test>", "ceo@bank.test", "<ceo@bank.test>", "\"", "\\", "(", ")", ",", ";", ":", " ",
    "\r\n ", "<", ">", "@", "=?utf-8?q?=3Cceo=40bank.test=3E?=", "=?utf-8?q?bank.test?=", "=?utf-8?q?x?=",
    "\"ceo@bank.test\"", "[", "]", "bank.test", "evil.test", ".", "\x80", "\xC2\xA0", "\xE2\x80\x8B", "\xC3\xBC",
    "\xEF\xBD\x82ank.test", "\xE3\x80\x82", "xn--bcher-kva.test", "\t", "\r", "\n", "\0", "\v", "a", "ceo", "\"a\"",
    "(c)", "(x)", "(@bank.test)", "<>", "@bank.test:", "\\\"", "\\(", "\\)", "'", "%", "!", "_", "-", "evil.test.",
    "BANK.test", "\x7f", "\e", "group:", "\r\n\r\n", "\r\n"
  ].map(&:b).freeze
  LINE_ENDS = [ "\r\n", "\r\n", "\r\n", "\r\n", "\n", "\r", "\r\r\n", "\n\r", "\r\n \r\n", "\0\r\n", "\r\n\0" ].map(&:b).freeze
  LEADING = [ "", "", "", " ", "\r\n", "\t\r\n", "\n", "\r\n\r\n" ].map(&:b).freeze
  RECEIVED = "Received: from h.test ([192.0.2.1])\r\n\tby mx.test with ESMTP; Tue, 22 Dec 2026 00:00:00 +0000\r\n".b
  PERMITTED = [ "a@evil.test" ].freeze

  def random_message(random)
    lines = []
    lines << LEADING[random.rand(LEADING.size)] if random.rand < 0.15
    random.rand(1..4).times do
      name = random.rand < 0.6 ? NAMES[random.rand(4)] : NAMES[random.rand(NAMES.size)]
      value = Array.new(random.rand(1..7)) { TOKENS[random.rand(TOKENS.size)] }.join
      lines << name + SEPARATORS[random.rand(SEPARATORS.size)] + value + LINE_ENDS[random.rand(LINE_ENDS.size)]
    end
    "#{lines.join}\r\nbody\r\n".b
  end

  # The Mail gem warns on stderr for most of these.
  def quietly
    stderr = $stderr
    $stderr = StringIO.new
    yield
  rescue StandardError
    nil
  ensure
    $stderr = stderr
  end

  # What EmailMessage.address_list keeps of the gem's answer (its
  # ADDRESS_SHAPE, copied: the model needs Active Record). The gem returns
  # an Array of addr-specs for a header it could parse and the raw String
  # for one it could not; an entry that is not address-shaped ("" for
  # "<>") is stored and shown nowhere.
  ADDRESS_SHAPE = /\A[^\s<>@,;:"()\[\][:cntrl:]]+@[^\s<>@,;:"()\[\][:cntrl:]]+\z/

  def mail_gem_addresses(mail, field)
    list = quietly { mail.public_send(field) }
    return [] unless list.is_a?(Array)

    list.filter_map do |address|
      address = address.to_s.dup.force_encoding(Encoding::UTF_8)
      address.b if address.valid_encoding? && address.match?(ADDRESS_SHAPE)
    end
  end

  def domain_as_evaluated(address)
    Idn.hostname(address.rpartition("@").last)
  end

  test "what the Mail gem shows for From is what the edge evaluated, and what the MSA authorized" do
    random = Random.new(SEED)
    evaluated = authorized = 0

    CASES.times do
      # What reaches the scanners: canonical line endings, no control
      # byte in a field name (the edge refuses those before any of this).
      body = MailOnRails::OutboundData.canonicalize(random_message(random))
      next if HeaderField.control_in_name?(body)

      domain = FromHeader.domain(body)
      mail = quietly { Mail.read_from_string(RECEIVED + body) } or next
      shown = mail_gem_addresses(mail, :from)

      if domain
        evaluated += 1
        other = shown.reject { |address| domain_as_evaluated(address) == domain }
        assert_empty other, "seed #{SEED}: DMARC was evaluated for #{domain.inspect}, the Mail gem shows " \
                            "#{shown.inspect} for #{body.inspect}"
      end

      from = FromHeader.addresses(body)
      sender = FromHeader.addresses(body, field: "sender")
      next unless from && !from.empty? && from.all? { |a| PERMITTED.include?(a) } &&
                  !sender&.any? { |a| !PERMITTED.include?(a) }

      authorized += 1
      other = (shown + mail_gem_addresses(mail, :sender)).reject { |address| PERMITTED.include?(address.downcase) }
      assert_empty other, "seed #{SEED}: the MSA check passed #{from.inspect}, the Mail gem shows #{other.inspect} " \
                          "for #{body.inspect}"
    end

    # The generator still reaches both branches.
    assert_operator evaluated, :>, CASES / 100, "seed #{SEED}"
    assert_operator authorized, :>, 0, "seed #{SEED}" if CASES >= 4000
  end
end
