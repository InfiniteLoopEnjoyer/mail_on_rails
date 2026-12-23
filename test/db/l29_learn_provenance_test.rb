# frozen_string_literal: true

require_relative "test_helper"
require "fake_rspamd"

# Audit 2026-12-22 L29: any mailbox login could train the Bayes classifier
# every account's mail is scored by - APPEND anything into Junk and it was
# learned as spam, APPEND and move it out and it was learned as ham, with
# no limit. Learning now needs a message the mailroom filed (the row
# carries rspamd's score or the sender-auth verdicts) and is capped per
# account per day. The account's own sender rule is still written.
class L29LearnProvenanceTest < DbSuite::TestCase
  RAW = "From: spammer@remote.test\r\nTo: bob@example.test\r\nSubject: hi\r\n\r\nbody\r\n"
  SCORED = { spam_score: 0.4, spam_threshold: 6.0, spam_action: "no action" }.freeze

  def setup
    super
    enqueued.clear
    @saved_addr = ENV["SMTP_RSPAMD_CONTROLLER_ADDR"]
    @account = MailOnRails::EmailAccount.create!(email: "bob@example.test", password: "a-long-test-password")
  end

  def teardown
    ENV["SMTP_RSPAMD_CONTROLLER_ADDR"] = @saved_addr
    ENV.delete("SMTP_RSPAMD_CONTROLLER_ADDR") if @saved_addr.nil?
  end

  def junk = @account.junk_mailbox
  def inbox = @account.inbox
  def enqueued = MailOnRails::LearnSpamJob.queue_adapter.enqueued_jobs
  def learn_classes = enqueued.select { |job| job[:job] == MailOnRails::LearnSpamJob }.map { |job| job[:args].last }
  def rules = @account.sender_rules.pluck(:address, :verdict)

  def uploaded(mailbox, raw = RAW) = MailOnRails::EmailMessage.deliver_raw(mailbox, raw)
  def unique_raw(i) = RAW.sub("Subject: hi", "Subject: hi #{i}")

  test "an uploaded message filed into Junk writes the rule and enqueues no learn job" do
    appended = uploaded(junk) # what IMAP APPEND and the .eml import do

    assert_equal "spam", MailOnRails::JunkFeedback.filed(appended, from: nil, to: junk, source: "imap")

    assert_equal [ [ "spammer@remote.test", "deny" ] ], rules
    assert_empty learn_classes
  end

  test "an uploaded message moved in and out of Junk never trains either class" do
    moved = uploaded(inbox).move_to!(junk, source: "imap")
    moved.move_to!(inbox, source: "imap")

    assert_equal [ [ "spammer@remote.test", "allow" ] ], rules
    assert_empty learn_classes
  end

  test "a message the mailroom filed still trains, by its score or by its auth verdicts" do
    MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(1), **SCORED).move_to!(junk)
    MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(2), auth_results: "mail.test; spf=pass; dmarc=pass").move_to!(junk)

    assert_equal %w[spam spam], learn_classes
  end

  test "the verdict travels with a move, so a rescue out of Junk still learns ham" do
    filed = MailOnRails::EmailMessage.deliver_raw(junk, RAW, spam_score: 14.0, spam_threshold: 6.0, spam_action: "add header")

    filed.move_to!(inbox)

    assert_equal [ "ham" ], learn_classes
  end

  test "arrived_through_mailroom? reads the row, and the scope agrees" do
    scored = MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(1), spam_score: 0.0)
    judged = MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(2), auth_results: "mail.test; dmarc=fail")
    scanned = MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(3), scan_status: "clean")
    sent = MailOnRails::EmailMessage.deliver_raw(inbox, unique_raw(4), authenticated_as: "bob@example.test")

    assert scored.arrived_through_mailroom?
    assert judged.arrived_through_mailroom?
    assert_not scanned.arrived_through_mailroom?, "a scan verdict is also set by APPEND and by a manual rescan"
    assert_not sent.arrived_through_mailroom?
    assert_equal [ scored.id, judged.id ].sort, MailOnRails::EmailMessage.arrived_through_mailroom.pluck(:id).sort
  end

  test "the job refuses a row with no verdict, whoever enqueued it" do
    appended = uploaded(junk)
    FakeRspamd.serving("no action") do |addr, fake|
      ENV["SMTP_RSPAMD_CONTROLLER_ADDR"] = addr
      MailOnRails::LearnSpamJob.perform_now(appended.id, appended.email_object_id, @account.id, "spam")
      MailOnRails::LearnSpamJob.perform_now(0, appended.email_object_id, @account.id, "spam") # by content id
      assert_empty fake.requests
    end
  end

  test "the job's content-id fallback picks the mailroom's copy over an uploaded one" do
    uploaded(inbox)
    filed = MailOnRails::EmailMessage.deliver_raw(junk, RAW, **SCORED)
    FakeRspamd.serving("no action") do |addr, fake|
      ENV["SMTP_RSPAMD_CONTROLLER_ADDR"] = addr
      MailOnRails::LearnSpamJob.perform_now(0, filed.email_object_id, @account.id, "spam")
      assert_equal 1, fake.requests.size
    end
  end

  test "an account's learns stop at the daily cap; its rules and its moves do not" do
    cap = MailOnRails::JunkFeedback::MAX_LEARNS_PER_DAY
    cap.times { assert MailOnRails::JunkFeedback.claim_learn_slot(@account.id) }

    moved = MailOnRails::EmailMessage.deliver_raw(inbox, RAW, **SCORED).move_to!(junk)

    assert_equal junk, moved.mailbox
    assert_equal [ [ "spammer@remote.test", "deny" ] ], rules
    assert_empty learn_classes
    assert_not MailOnRails::JunkFeedback.claim_learn_slot(@account.id)
  end

  test "the cap is per account and per day" do
    other = MailOnRails::EmailAccount.create!(email: "carol@example.test", password: "a-long-test-password")
    now = Time.utc(2026, 12, 22, 23, 59, 30)
    MailOnRails::JunkFeedback::MAX_LEARNS_PER_DAY.times { MailOnRails::JunkFeedback.claim_learn_slot(@account.id, now: now) }

    assert_not MailOnRails::JunkFeedback.claim_learn_slot(@account.id, now: now)
    assert MailOnRails::JunkFeedback.claim_learn_slot(other.id, now: now), "another account has its own budget"
    assert MailOnRails::JunkFeedback.claim_learn_slot(@account.id, now: now + 60), "and the next UTC day a fresh one"
  end

  test "the send-quota sweep leaves today's learn count alone and clears yesterday's" do
    now = Time.utc(2026, 12, 22, 12, 0, 0)
    MailOnRails::JunkFeedback::MAX_LEARNS_PER_DAY.times { MailOnRails::JunkFeedback.claim_learn_slot(@account.id, now: now) }

    MailOnRails::SendQuotaSlot.prune!(window: 3600, now: now + 6.hours)
    assert_not MailOnRails::JunkFeedback.claim_learn_slot(@account.id, now: now + 6.hours), "the count survived the sweep"

    MailOnRails::SendQuotaSlot.prune!(window: 3600, now: now + 2.days)
    assert_equal 0, MailOnRails::SendQuotaSlot.where("account_key LIKE 'bayes-learn:%'").count
  end

  test "the learn counter never shows up as an address's send quota" do
    MailOnRails::JunkFeedback.claim_learn_slot(@account.id)

    assert_equal 0, MailOnRails::SendQuotaSlot.used(@account.email, window: 86_400)
  end
end
