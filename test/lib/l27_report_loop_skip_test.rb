# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/aggregate_report"

# The report-loop cuts must not hide mail that failed DMARC (audit
# 2026-12-22 L27). The edge used to skip the aggregate event for any
# null-sender message whose first 256 KiB held a string shaped like one
# of our report Message-IDs - any id, any submitter - and for any mail
# addressed only to dmarc@ / tls-rpt@. Both tests are of things the
# sending client writes. A spoofer of bank.test who sent MAIL FROM:<>
# with that string in the body was still judged by DMARC, and our
# nightly report to bank.test left the attempt out.
class L27ReportLoopSkipTest < Minitest::Test
  Report = MailOnRails::AggregateReport

  OURS = Report.message_id("dmarc", "1789344000.remote.test.1c9cc08ed6b9", "hosted.test")
  BOUNCE = "From: postmaster@remote.test\r\nIn-Reply-To: #{OURS}\r\nSubject: Undeliverable\r\n\r\nmailbox full\r\n".freeze

  def skip?(data, result:, mail_from: "", recipients: [ "dmarc@hosted.test" ])
    Report.skip_dmarc_event?(data, mail_from: mail_from, recipients: recipients, result: result)
  end

  test "a null-sender, DMARC-failing message quoting a report id still records an event" do
    spoof = "From: security@bank.test\r\nSubject: Undeliverable\r\n\r\n#{OURS}\r\n"

    assert_not skip?(spoof, result: :fail, recipients: [ "user@hosted.test" ])
    assert_not skip?(spoof, result: :fail, recipients: [ "bounce+m7-0123456789ab@hosted.test" ])
    assert_not skip?(spoof, result: "fail", recipients: [ "user@hosted.test" ]), "a string verdict reads the same"
  end

  test "failing mail addressed only to the report mailboxes still records an event" do
    imitation = "From: noreply-dmarc-support@bank.test\r\nSubject: Report domain: hosted.test\r\n\r\n"

    assert_not skip?(imitation, result: :fail, mail_from: "x@evil.test", recipients: [ "dmarc@hosted.test" ])
    assert_not skip?(imitation, result: :fail, mail_from: "x@evil.test", recipients: %w[dmarc@hosted.test tls-rpt@hosted.test])
  end

  test "the two real loops are still cut: both are made of mail that passes" do
    # The bounce of our report, back at the address that sent it.
    assert skip?(BOUNCE, result: :pass, recipients: [ "dmarc@hosted.test" ])
    assert skip?(BOUNCE, result: :pass, recipients: [ "bounce+m7-0123456789ab@hosted.test" ])
    # Another receiver's report to us.
    assert skip?("From: noreply@reporter.test\r\n\r\nreport\r\n", result: :pass, mail_from: "noreply@reporter.test",
                                                                  recipients: [ "dmarc@hosted.test" ])
  end

  test "a report id minted for someone else's submitter is not ours" do
    theirs = Report.message_id("dmarc", "1789344000.remote.test.abc", "elsewhere.test")
    quoting_theirs = "From: postmaster@remote.test\r\nIn-Reply-To: #{theirs}\r\n\r\nfull\r\n"

    assert_not skip?(quoting_theirs, result: :pass, recipients: [ "user@hosted.test" ])
    assert_not Report.references?(quoting_theirs, submitters: [ "hosted.test" ])
    assert Report.references?(quoting_theirs, submitters: [ "ELSEWHERE.test " ]), "domains compare case-insensitively"
    assert Report.references?("#{theirs} and then #{OURS}", submitters: [ "hosted.test" ]), "every id in the scan is looked at"
    assert_not Report.references?(BOUNCE, submitters: []), "no submitter of ours, nothing of ours"
  end

  test "the submitter is taken from where the bounce was addressed" do
    assert skip?(BOUNCE, result: :pass, recipients: [ "user@other.test", "dmarc@hosted.test" ])
    assert_not skip?(BOUNCE, result: :pass, recipients: [ "user@other.test" ]), "addressed to a domain the id was not minted for"
    assert_not skip?(BOUNCE, result: :pass, recipients: [ "hosted.test" ]), "a bare word is not an address"
    assert_not skip?(BOUNCE, result: :pass, recipients: [])
  end

  test "mail with a sender is not a bounce, whatever it quotes" do
    assert_not skip?(BOUNCE, result: :pass, mail_from: "someone@remote.test", recipients: [ "user@hosted.test" ])
  end

  test "ordinary passing mail is recorded as before" do
    assert_not skip?("From: a@remote.test\r\n\r\nhi\r\n", result: :pass, mail_from: "a@remote.test",
                                                         recipients: [ "user@hosted.test" ])
    assert_not skip?("From: a@remote.test\r\n\r\nhi\r\n", result: :pass, mail_from: "a@remote.test",
                                                         recipients: %w[dmarc@hosted.test user@hosted.test])
  end

  test "no verdict worth an event is not a reason to skip either" do
    %i[none temperror permerror].each { |result| assert_not skip?(BOUNCE, result: result) }
    assert_not skip?(BOUNCE, result: nil)
  end

  test "the calls the SMTP edge makes today keep their meaning" do
    assert Report.references?(BOUNCE)
    assert Report.for_report_mailboxes?([ "dmarc@hosted.test" ])
    assert_not Report.references?("Message-ID: <abc@hosted.test>")
  end
end
