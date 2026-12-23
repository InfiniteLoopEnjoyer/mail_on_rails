# frozen_string_literal: true

require_relative "test_helper"

# Two stores that only ever grew now have a retention (audit 2026-12-22
# L26): the outbound queue's finished rows, each holding a whole message
# per recipient, and the mail in the machine-read accounts every hosted
# domain gets - well-known addresses with no quota that anyone can write
# to. Nothing but a manual delete ever removed anything from either.
class L26RetentionTest < DbSuite::TestCase
  Message = MailOnRails::SmtpOutboundMessage

  def setup
    super
    ActiveJob::Base.logger = ActiveSupport::Logger.new(File::NULL)
  end

  # --- smtp_outbound_messages ----------------------------------------------

  BODY = "From: a@hosted.test\r\nSubject: hello\r\n\r\n#{"body " * 200}"

  def finished(status, age:)
    row = Message.create!(mail_from: "a@hosted.test", recipient: "x@remote.test", data: BODY,
                          next_attempt_at: Time.current, status: status, sent_at: (age.ago if status == :sent))
    row.update_columns(updated_at: age.ago)
    row
  end

  test "the retention constants keep the complaint check supplied" do
    assert_equal 30.days, Message::DATA_RETENTION
    assert_equal 90.days, Message::RETENTION
    assert_operator Message::RETENTION, :>=, MailOnRails::IngestFblReportJob::COMPLAINT_WINDOW,
                    "a sent row must outlive the window in which a complaint about it counts"
  end

  test "sent and failed rows lose their message after 30 days and go after 90" do
    recent_sent = finished(:sent, age: 29.days)
    old_sent = finished(:sent, age: 31.days)
    old_failed = finished(:failed, age: 45.days)
    ancient_sent = finished(:sent, age: 91.days)
    ancient_failed = finished(:failed, age: 120.days)

    assert_equal [ 2, 2 ], Message.prune!

    assert_equal BODY, recent_sent.reload.data
    assert_equal "", old_sent.reload.data
    assert_equal "", old_failed.reload.data
    assert_equal "x@remote.test", old_sent.recipient, "the row itself stays: outbox history, VERP, complaints"
    assert_not Message.exists?(ancient_sent.id)
    assert_not Message.exists?(ancient_failed.id)
  end

  test "pruning does not restart a row's clock, and a second run finds nothing to do" do
    old_sent = finished(:sent, age: 31.days)
    before = old_sent.updated_at

    Message.prune!

    assert_in_delta before.to_f, old_sent.reload.updated_at.to_f, 0.001
    assert_equal [ 0, 0 ], Message.prune!
  end

  test "mail still queued is never pruned, however old" do
    pending = finished(:pending, age: 200.days)
    delivering = finished(:delivering, age: 200.days)

    assert_equal [ 0, 0 ], Message.prune!

    assert_equal BODY, pending.reload.data
    assert_equal BODY, delivering.reload.data
  end

  test "an emptied sent row still answers the complaint check and VERP" do
    row = finished(:sent, age: 31.days)
    Message.prune!

    assert_equal row, MailOnRails::VerpAddress.decode(MailOnRails::VerpAddress.encode(row))
  end

  # --- the machine-read accounts ---------------------------------------------

  def account!(email)
    MailOnRails::EmailAccount.find_by(email: email) ||
      MailOnRails::EmailAccount.create!(email: email, password: "a-long-test-password")
  end

  def file(account, age:, mailbox: "INBOX", body: "report")
    folder = account.mailboxes.find_by!(name: mailbox)
    message = MailOnRails::EmailMessage.deliver_raw(folder, "From: reporter@remote.test\r\nSubject: s\r\n\r\n#{body}\r\n")
    message.update_columns(created_at: age.ago)
    message
  end

  test "mail older than 90 days leaves dmarc@, tls-rpt@, fbl@, unsubscribe@ and bounce@" do
    MailOnRails::Domain.create!(name: "hosted.test")
    assert_equal 90.days, MailOnRails::PruneSystemMailJob::RETENTION
    old = {}
    recent = {}
    %w[dmarc tls-rpt fbl unsubscribe bounce].each do |local|
      account = account!("#{local}@hosted.test")
      old[local] = file(account, age: 91.days)
      recent[local] = file(account, age: 89.days)
    end

    MailOnRails::PruneSystemMailJob.new.perform

    old.each { |local, message| assert_not MailOnRails::EmailMessage.exists?(message.id), "#{local}@: old mail gone" }
    recent.each { |local, message| assert MailOnRails::EmailMessage.exists?(message.id), "#{local}@: recent mail kept" }
  end

  test "postmaster@ and people's accounts are left alone" do
    MailOnRails::Domain.create!(name: "hosted.test")
    kept = [ file(account!("postmaster@hosted.test"), age: 400.days), file(account!("alice@hosted.test"), age: 400.days) ]

    MailOnRails::PruneSystemMailJob.new.perform

    kept.each { |message| assert MailOnRails::EmailMessage.exists?(message.id) }
  end

  test "an account that merely shares a system name at a domain not hosted here is not touched" do
    MailOnRails::Domain.create!(name: "hosted.test")
    message = file(account!("dmarc@elsewhere.test"), age: 400.days)

    MailOnRails::PruneSystemMailJob.new.perform

    assert MailOnRails::EmailMessage.exists?(message.id)
  end

  test "the Sent copies of our own reports age out too" do
    MailOnRails::Domain.create!(name: "hosted.test")
    dmarc = account!("dmarc@hosted.test")
    sent = file(dmarc, age: 100.days, mailbox: MailOnRails::Mailbox::SENT)

    MailOnRails::PruneSystemMailJob.new.perform

    assert_not MailOnRails::EmailMessage.exists?(sent.id)
  end

  test "a pruned message gives back its bytes and leaves an expunge tombstone" do
    MailOnRails::Domain.create!(name: "hosted.test")
    bounce = account!("bounce@hosted.test")
    message = file(bounce, age: 100.days, body: "x" * 5_000)
    inbox = message.mailbox
    assert_operator bounce.reload.used_bytes, :>=, 5_000

    MailOnRails::PruneSystemMailJob.new.perform

    assert_equal 0, bounce.reload.used_bytes
    assert_equal [ message.uid ], inbox.expunged_messages.pluck(:uid)
  end
end
