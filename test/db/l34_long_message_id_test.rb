# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 L34: message_id is an indexed column, and PostgreSQL
# refuses a btree row past about 2,700 bytes - so one long Message-ID
# (folded over several lines, which the SMTP line limit does not prevent)
# made the INSERT fail: inbound mail the edge had answered 250 for was not
# delivered, and IMAP APPEND answered a temporary error forever. The id is
# now stored cut to EmailMessage::MAX_MESSAGE_ID_LENGTH, and the ids in
# In-Reply-To / References are compared with the same cut.
class L34LongMessageIdTest < DbSuite::TestCase
  LIMIT = MailOnRails::EmailMessage::MAX_MESSAGE_ID_LENGTH

  def setup
    super
    @account = MailOnRails::EmailAccount.create!(email: "user@example.test", password: "pw-123456")
    @inbox = @account.inbox
  end

  def raw(message_id_header, extra = "")
    "From: a@remote.test\r\nTo: user@example.test\r\nSubject: long id\r\n#{message_id_header}\r\n#{extra}\r\nbody\r\n"
  end

  # Random letters and digits: nothing an index can compress away.
  def random_id(length) = "#{SecureRandom.alphanumeric(length)}@remote.test"

  test "a 5 KB Message-ID is stored, cut to the limit" do
    id = random_id(5_000)

    message = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <#{id}>"))

    assert message.persisted?
    assert_equal id[0, LIMIT], message.message_id
    assert_equal 1, @inbox.email_messages.where(message_id: message.message_id).count, "and found through the index"
  end

  test "a Message-ID folded over several lines is stored too" do
    id = Array.new(4) { SecureRandom.alphanumeric(900) }.join("\r\n ")

    message = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <#{id}@remote.test>"))

    assert message.persisted?
    assert_operator message.message_id.to_s.length, :<=, LIMIT
  end

  test "an id of ordinary length is stored whole" do
    id = "#{SecureRandom.alphanumeric(LIMIT - 12)}@remote.test"

    message = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <#{id}>"))

    assert_equal id, message.message_id
  end

  test "a reply to a long id still joins its thread, by In-Reply-To or References" do
    id = random_id(3_000)
    parent = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <#{id}>"))

    by_reply = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <r1@remote.test>", "In-Reply-To: <#{id}>\r\n"))
    by_refs = MailOnRails::EmailMessage.deliver_raw(@inbox, raw("Message-ID: <r2@remote.test>", "References: <#{id}>\r\n"))

    assert_equal id[0, LIMIT], by_reply.in_reply_to
    assert_equal parent.thread_id, by_reply.thread_id
    assert_equal parent.thread_id, by_refs.thread_id
  end
end
