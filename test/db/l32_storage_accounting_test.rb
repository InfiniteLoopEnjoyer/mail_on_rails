# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 L32: used_bytes must follow the rows really deleted.
# Two sessions destroying the same message both ran the after_destroy
# accounting (the counter went negative, two tombstones for one message);
# deleting a folder never gave its messages' bytes back (delete_all skips
# the per-message callback), so an account could be pinned at its quota
# with nothing stored.
class L32StorageAccountingTest < DbSuite::TestCase
  def raw(size = 1_000)
    "Message-ID: <#{SecureRandom.hex(8)}@local.test>\r\nFrom: a@remote.test\r\nSubject: hi\r\n\r\n#{"x" * size}\r\n"
  end

  def setup
    super
    @account = MailOnRails::EmailAccount.create!(email: "user@example.test", password: "pw-123456")
    @inbox = @account.inbox
  end

  def stored_bytes
    MailOnRails::EmailMessage.joins(:mailbox)
                             .where(MailOnRails::Mailbox.table_name => { email_account_id: @account.id }).sum(:size)
  end

  def deliver(mailbox = @inbox, size = 1_000)
    MailOnRails::EmailMessage.deliver_raw(mailbox, raw(size))
  end

  test "a second destroy of an already deleted message accounts for nothing" do
    message = deliver
    kept = deliver
    stale = MailOnRails::EmailMessage.find(message.id) # what a second session still holds

    message.destroy!
    stale.destroy!

    assert_equal kept.size, @account.reload.used_bytes
    assert_equal stored_bytes, @account.used_bytes
    assert_equal 1, MailOnRails::ExpungedMessage.where(mailbox_id: @inbox.id).count, "one tombstone per message"
  end

  test "two sessions destroying the same messages at once leave the counter at what is stored" do
    messages = Array.new(20) { deliver }
    keep = deliver
    copies = Array.new(2) { MailOnRails::EmailMessage.where(id: messages.map(&:id)).order(:uid).to_a }

    threads = copies.map do |rows|
      Thread.new do
        rows.each do |row|
          row.destroy!
        rescue ActiveRecord::Deadlocked, ActiveRecord::StatementInvalid
          retry
        end
      ensure
        ActiveRecord::Base.connection_pool.release_connection
      end
    end
    threads.each(&:join)

    assert_equal [ keep.id ], @inbox.email_messages.pluck(:id)
    assert_equal keep.size, @account.reload.used_bytes
    assert_equal messages.size, MailOnRails::ExpungedMessage.where(mailbox_id: @inbox.id).count
  end

  test "deleting a folder gives its messages' bytes back to the account" do
    deliver # stays, in INBOX
    before = @account.reload.used_bytes
    @account.update!(quota_bytes: 20_000)

    6.times do
      folder = @account.mailboxes.create!(name: "Import")
      3.times { deliver(folder, 5_000) }
      folder.destroy!
    end

    assert_equal before, @account.reload.used_bytes
    assert_equal stored_bytes, @account.used_bytes
    assert deliver(@inbox, 5_000).persisted?, "the account is not pinned at its quota by folders that no longer exist"
  end

  test "a refused folder deletion changes nothing" do
    deliver
    before = @account.reload.used_bytes

    assert_not @inbox.destroy
    assert_equal before, @account.reload.used_bytes
    assert_equal 1, @inbox.email_messages.count
  end

  test "deleting the account does not trip over its mailboxes' accounting" do
    deliver
    @account.destroy!

    assert_equal 0, MailOnRails::EmailMessage.count
    assert_equal 0, MailOnRails::Mailbox.count
  end

  test "used_bytes never goes below zero" do
    message = deliver
    @account.update_columns(used_bytes: 10) # a counter that drifted low before the fix

    message.destroy!
    assert_equal 0, @account.reload.used_bytes

    MailOnRails::EmailAccount.release_bytes(@account.id, 5_000)
    assert_equal 0, @account.reload.used_bytes
  end

  test "a move keeps the counter and never duplicates the message" do
    message = deliver
    trash = @account.trash_mailbox
    stale = MailOnRails::EmailMessage.find(message.id)
    before = @account.reload.used_bytes

    message.move_to!(trash)
    assert_raises(ActiveRecord::RecordNotFound) { stale.move_to!(trash) }

    assert_equal 1, trash.email_messages.count
    assert_equal 0, @inbox.email_messages.count
    assert_equal before, @account.reload.used_bytes
  end

  test "recount_used_bytes! repairs a drifted counter, one account or all of them" do
    deliver
    deliver
    other = MailOnRails::EmailAccount.create!(email: "other@example.test", password: "pw-123456")
    MailOnRails::EmailMessage.deliver_raw(other.inbox, raw)
    right = other.reload.used_bytes
    actual = stored_bytes

    @account.update_columns(used_bytes: -3_018_080)
    assert_equal actual, @account.recount_used_bytes!
    assert_equal actual, @account.reload.used_bytes

    @account.update_columns(used_bytes: actual + 1_000_105)
    assert_equal 1, MailOnRails::EmailAccount.recount_used_bytes!, "only the account that was wrong is counted"
    assert_equal actual, @account.reload.used_bytes
    assert_equal right, other.reload.used_bytes
  end
end
