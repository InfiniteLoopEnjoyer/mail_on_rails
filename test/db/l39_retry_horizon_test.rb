# frozen_string_literal: true

require_relative "test_helper"
require "active_support/testing/time_helpers"

# A deferred message is retried for as long as its delayed-delivery
# notice says it will be (audit 2026-12-22 L39). The attempt limit used
# to equal the number of backoff steps, so the eighth failure was final
# and the last step (12 hours) was never waited: mail bounced 10 h 51 min
# after it was queued, while Will-Retry-Until - summed over all eight
# steps - promised 22 h 51 min. With outbound DNS failing closed, an
# eleven-hour resolver outage bounced everything queued at its start.
class L39RetryHorizonTest < DbSuite::TestCase
  include ActiveSupport::Testing::TimeHelpers

  Message = MailOnRails::SmtpOutboundMessage

  def teardown
    travel_back
  end

  test "the schedule, the attempt limit and the promised deadline are one list" do
    assert_equal Message::BACKOFF_MINUTES.size + 1, Message::MAX_ATTEMPTS, "the first attempt, then a retry per step"
    assert_equal Message::BACKOFF_MINUTES.sum.minutes, Message::RETRY_HORIZON
    assert_equal 22.hours + 51.minutes, Message::RETRY_HORIZON
  end

  test "a message that fails every attempt is given up on exactly at its retry deadline" do
    queued_at = Time.utc(2026, 12, 22, 9, 0, 0)
    travel_to queued_at
    message = Message.create!(mail_from: "a@hosted.test", recipient: "y@dest.test", data: "x", next_attempt_at: Time.current)
    deadline = message.retry_deadline
    waits = []

    # Each attempt happens the moment it falls due and fails at once.
    while message.record_failure!("DNS lookup failed", permanent: false) == :deferred
      waits << ((message.next_attempt_at - Time.current) / 60).round
      travel_to message.next_attempt_at
    end

    assert_equal Message::BACKOFF_MINUTES, waits, "every step is waited, the last one included"
    assert_equal Message::MAX_ATTEMPTS, message.attempts
    assert_predicate message.reload, :failed?
    assert_equal deadline, Time.current, "given up on at the moment Will-Retry-Until named, not before"
    assert_equal queued_at + Message::RETRY_HORIZON, deadline
  end

  test "the delayed notice promises the same moment" do
    travel_to Time.utc(2026, 12, 22, 9, 0, 0)
    message = Message.create!(mail_from: "a@hosted.test", recipient: "y@dest.test", data: "From: a@hosted.test\r\n\r\nhi",
                              next_attempt_at: Time.current)

    notice = MailOnRails::DeliveryStatusNotification.delayed(message: message, error: "451 try later").to_s

    assert_includes notice, "Will-Retry-Until: #{(message.created_at + Message::RETRY_HORIZON).rfc2822}"
  end

  test "a permanent failure is still final on the spot" do
    message = Message.create!(mail_from: "a@hosted.test", recipient: "y@dest.test", data: "x", next_attempt_at: Time.current)

    assert_equal :failed, message.record_failure!("550 no such user", permanent: true)
    assert_equal 1, message.attempts
  end
end
