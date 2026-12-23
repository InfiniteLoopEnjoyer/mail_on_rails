# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 L36: UIDVALIDITY was the creation second, so DELETE +
# CREATE of the same name inside one second gave the new mailbox the old
# UIDVALIDITY with UIDs restarting at 1 - two different messages under one
# (name, UIDVALIDITY, UID). It now derives from the row id, which is never
# reused.
class L36UidValidityTest < DbSuite::TestCase
  def setup
    super
    @account = MailOnRails::EmailAccount.create!(email: "user@example.test", password: "pw-123456")
  end

  test "create, delete, create of the same name never reuses a value and always goes up" do
    values = Array.new(5) do
      mailbox = @account.mailboxes.create!(name: "Work")
      value = mailbox.reload.uid_validity
      mailbox.destroy!
      value
    end

    assert_equal 5, values.uniq.size, "five mailboxes named Work inside one second: #{values.inspect}"
    assert_equal values.sort, values, "RFC 3501: a later mailbox of the same name needs a greater UIDVALIDITY"
  end

  test "no two mailboxes of an account share a value, the default folders included" do
    @account.mailboxes.create!(name: "Archive")

    values = @account.mailboxes.pluck(:uid_validity)

    assert_equal values.size, values.uniq.size
  end

  test "a deleted folder's value is not handed to a folder renamed into its place" do
    old = @account.mailboxes.create!(name: "Work")
    old_value = old.reload.uid_validity
    other = @account.mailboxes.create!(name: "Other")
    old.destroy!

    other.update!(name: "Work")

    refute_equal old_value, other.reload.uid_validity
  end

  test "new values sit above every clock-era value and inside the signed 32-bit column" do
    mailbox = @account.mailboxes.create!(name: "Archive")

    assert_equal MailOnRails::Mailbox::UID_VALIDITY_BASE + mailbox.id, mailbox.uid_validity
    assert_equal mailbox.uid_validity, mailbox.reload.uid_validity
    assert_operator mailbox.uid_validity, :>, Time.now.to_i
    assert_operator mailbox.uid_validity, :<, 2**31
  end

  test "a caller's own uid_validity is kept" do
    mailbox = @account.mailboxes.create!(name: "Imported", uid_validity: 1_234_567)

    assert_equal 1_234_567, mailbox.reload.uid_validity
  end
end
