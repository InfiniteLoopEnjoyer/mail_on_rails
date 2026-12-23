# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 L31: one STORE put 128 keywords of 255 bytes on every
# message of a mailbox - 32 KiB of flags per message, held by every session
# that selects it. EmailMessage now bounds a message's keywords (system
# flags aside) in number and in total bytes, for every writer.
class L31KeywordLimitsTest < DbSuite::TestCase
  Message = MailOnRails::EmailMessage
  SYSTEM = [ "\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft" ].freeze

  def setup
    super
    @account = MailOnRails::EmailAccount.create!(email: "user@example.test", password: "pw-123456")
    @inbox = @account.inbox
  end

  def deliver(flags = [])
    Message.deliver_raw(@inbox, "Message-ID: <#{SecureRandom.hex(6)}@x.test>\r\nSubject: s\r\n\r\nb\r\n", flags: flags)
  end

  def keywords(count, bytes_each = 8) = Array.new(count) { |i| "k#{i}".ljust(bytes_each, "x") }

  test "real keywords and every system flag are fine" do
    message = deliver(SYSTEM + %w[$Forwarded $MDNSent NonJunk $label1 $label2])

    assert message.update(flags: message.flags + keywords(Message::MAX_KEYWORDS - 5))
    assert_equal Message::MAX_KEYWORDS, Message.keyword_load(message.flags).first
  end

  test "a 33rd keyword is refused, on update and on delivery" do
    message = deliver(keywords(Message::MAX_KEYWORDS))

    assert_not message.update(flags: message.flags + [ "one-more" ])
    assert_match(/too many keywords/, message.errors[:flags].join)
    assert_equal Message::MAX_KEYWORDS, message.reload.flags.size
    assert_raises(ActiveRecord::RecordInvalid) { deliver(keywords(Message::MAX_KEYWORDS + 1)) }
  end

  test "keywords totalling over 1 KiB are refused whatever their number" do
    message = deliver

    assert message.update(flags: keywords(4, 256)), "exactly #{Message::MAX_KEYWORD_BYTES} bytes"
    assert_not message.update(flags: keywords(4, 256) + [ "x" ])
    assert_not message.update(flags: keywords(5, 255))
  end

  test "system flags do not count toward either limit" do
    message = deliver(keywords(Message::MAX_KEYWORDS))

    assert message.update(flags: message.flags + SYSTEM)
    assert Message.keywords_within_limits?(message.flags)
  end

  test "a row stored over the limits still takes changes that do not add keywords" do
    message = deliver
    legacy = keywords(128, 255)
    message.update_columns(flags: legacy) # as one STORE could leave it before the limit existed
    message = Message.find(message.id)

    assert message.update(flags: legacy + [ "\\Seen" ]), "marking it read must not raise"
    assert message.update(flags: legacy.first(100) + [ "\\Seen" ]), "nor removing keywords"
    assert_not message.update(flags: legacy.first(100) + [ "\\Seen", "and-another" ]), "but it cannot grow"
    message.reload.mark_seen!
  end
end
