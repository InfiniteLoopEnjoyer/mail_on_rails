# frozen_string_literal: true

require_relative "test_helper"
require "zip"

# Who may make this server act on a report (audit 2026-12-22 M3).
#
# The reporter allowlist used to be a list of From: domains, and its
# default named mailbox providers' consumer domains whole: outlook.com,
# hotmail.com, yahoo.com, fastmail.com, mail.ru, comcast.net. Ordinary
# mail from a free mailbox there passes DMARC, so anyone with one could
# send an ARF to fbl@ and have every hosted sender's mail to ten
# addresses of their choosing suppressed, per message. Now:
#
#   - an allowlist entry is an exact address or a domain, and the default
#     names reporting addresses and hosts only;
#   - a complaint only suppresses an address this server delivered to in
#     the last 30 days (or that one of our VERP return paths ties to it);
#   - the report parsers ask a zip for its entry count before rubyzip
#     walks its directory.
class M3ReporterGateTest < DbSuite::TestCase
  ReportMessage = Struct.new(:id, :raw, :from_address, :dmarc) do
    def auth_result(mechanism) = mechanism == "dmarc" ? (dmarc || "pass") : nil
  end

  JOBS = [ MailOnRails::IngestFblReportJob, MailOnRails::IngestDmarcReportJob,
           MailOnRails::IngestTlsRptReportJob ].freeze

  def setup
    super
    ActiveJob::Base.logger = ActiveSupport::Logger.new(File::NULL)
  end

  def teardown
    MailOnRails::Settings.reset!
  end

  def reason(from_address, job: MailOnRails::IngestFblReportJob)
    job.new.send(:report_reporter_untrusted_reason, ReportMessage.new(1, "", from_address, "pass"))
  end

  # --- the allowlist ---------------------------------------------------

  test "an entry with a local part trusts that address and nothing else at the domain" do
    MailOnRails::Settings.overrides = { report_reporter_allowlist: [ "staff@provider.test" ] }

    JOBS.each do |job|
      assert_nil reason("staff@provider.test", job: job), job.name
      assert_nil reason("Staff@Provider.TEST", job: job), "#{job.name}: addresses compare case-insensitively"
      assert_match(/allowlist/, reason("someone@provider.test", job: job).to_s, job.name)
      assert_match(/allowlist/, reason("staff@mail.provider.test", job: job).to_s, "#{job.name}: no suffix match")
      assert_match(/allowlist/, reason("xstaff@provider.test", job: job).to_s, job.name)
    end
  end

  test "an entry without a local part is still a domain, subdomains included" do
    MailOnRails::Settings.overrides = { report_reporter_allowlist: [ "reports.provider.test", "@corp.test" ] }

    assert_nil reason("noreply@reports.provider.test")
    assert_nil reason("noreply@eu.reports.provider.test")
    assert_nil reason("dmarc@corp.test")
    assert_match(/allowlist/, reason("user@provider.test").to_s, "the parent of a listed host is not listed")
  end

  test "the default no longer trusts anyone with a free mailbox" do
    MailOnRails::Settings.reset!

    %w[randomperson1987@outlook.com someone@hotmail.com someone@yahoo.com someone@fastmail.com
       someone@mail.ru someone@comcast.net someone@gmail.com].each do |freemail|
      JOBS.each { |job| assert_match(/allowlist/, reason(freemail, job: job).to_s, "#{freemail} via #{job.name}") }
    end
  end

  test "the default still trusts the reporters themselves" do
    MailOnRails::Settings.reset!

    %w[noreply-dmarc-support@google.com noreply-smtp-tls-reporting@google.com dmarcreport@microsoft.com
       staff@hotmail.com noreply@dmarc.yahoo.com feedback@arf.mail.yahoo.com dmarc_support@corp.mail.ru].each do |reporter|
      assert_nil reason(reporter), reporter
    end
  end

  test "the default lists no consumer mailbox domain whole" do
    default = MailOnRails::Settings.definition(:report_reporter_allowlist).default
    consumer = %w[outlook.com hotmail.com live.com yahoo.com gmail.com comcast.net fastmail.com mail.ru aol.com icloud.com]

    assert_empty default & consumer
  end

  # --- evidence that the complaint is about our mail ---------------------

  def arf(from:, rcpts:, return_path: nil)
    original = +"From: <sender@hosted.test>\r\nSubject: original\r\n"
    original.prepend("Return-Path: <#{return_path}>\r\n") if return_path
    "From: <#{from}>\r\nTo: <fbl@hosted.test>\r\nSubject: complaint\r\nMIME-Version: 1.0\r\n" \
      "Content-Type: multipart/report; report-type=feedback-report; boundary=\"part\"\r\n\r\n" \
      "--part\r\nContent-Type: text/plain\r\n\r\nspam complaint\r\n" \
      "--part\r\nContent-Type: message/feedback-report\r\n\r\n" \
      "Feedback-Type: abuse\r\nUser-Agent: totally-real-fbl/1.0\r\nVersion: 1\r\n" \
      "#{rcpts.map { |rcpt| "Original-Rcpt-To: #{rcpt}\r\n" }.join}\r\n" \
      "--part\r\nContent-Type: message/rfc822\r\n\r\n#{original}\r\noriginal body\r\n--part--\r\n"
  end

  def outbound(recipient, status: :sent, sent_at: 2.days.ago)
    MailOnRails::SmtpOutboundMessage.create!(mail_from: "sender@hosted.test", recipient: recipient,
                                             data: "From: sender@hosted.test\r\n\r\nhi", next_attempt_at: Time.current,
                                             status: status, sent_at: sent_at)
  end

  def ingest(raw, from: "staff@hotmail.com")
    MailOnRails::IngestFblReportJob.new.perform(ReportMessage.new(1, raw, from, "pass"))
  end

  def suppressed?(address) = MailOnRails::SuppressedRecipient.suppressed?(address, sender: "owner@hosted.test")

  test "an ARF from a free mailbox naming addresses never mailed creates no row" do
    victims = %w[accountant@partner.test lawyer@firm.test family@gmail.test]

    ingest(arf(from: "randomperson1987@outlook.com", rcpts: victims), from: "randomperson1987@outlook.com")

    assert_equal 0, MailOnRails::SuppressedRecipient.count
  end

  test "even a listed reporter cannot suppress an address this server never mailed" do
    outbound("customer@remote.test")

    ingest(arf(from: "staff@hotmail.com", rcpts: %w[accountant@partner.test customer@remote.test]))

    assert_not suppressed?("accountant@partner.test")
    assert suppressed?("customer@remote.test"), "the genuine complaint in the same report still counts"
  end

  test "a JMRP-shaped report from the listed address about a recently mailed recipient suppresses it" do
    outbound("Someone@Hotmail.test")
    jmrp = arf(from: "staff@hotmail.com", rcpts: [])
           .sub("From: <sender@hosted.test>\r\n", "X-HmXmrOriginalRecipient: <someone@hotmail.test>\r\nFrom: <sender@hosted.test>\r\n")

    ingest(jmrp)

    row = MailOnRails::SuppressedRecipient.sole
    assert_equal "someone@hotmail.test", row.email
    assert_nil row.sender
  end

  test "only a delivery inside the window counts, and only a delivery" do
    window = MailOnRails::IngestFblReportJob::COMPLAINT_WINDOW
    assert_equal 30.days, window
    outbound("old@remote.test", sent_at: (window + 1.day).ago)
    outbound("queued@remote.test", status: :pending, sent_at: nil)
    outbound("bounced@remote.test", status: :failed, sent_at: nil)
    outbound("recent@remote.test", sent_at: (window - 1.day).ago)

    ingest(arf(from: "staff@hotmail.com", rcpts: %w[old@remote.test queued@remote.test bounced@remote.test recent@remote.test]))

    assert_equal [ "recent@remote.test" ], MailOnRails::SuppressedRecipient.pluck(:email)
  end

  test "one of our VERP return paths on the original is evidence past the window" do
    message = outbound("subscriber@remote.test", sent_at: 60.days.ago)
    verp = MailOnRails::VerpAddress.encode(message)

    ingest(arf(from: "staff@hotmail.com", rcpts: %w[subscriber@remote.test], return_path: verp))

    assert suppressed?("subscriber@remote.test")
  end

  test "a VERP return path only vouches for the recipient its message went to" do
    message = outbound("subscriber@remote.test", sent_at: 60.days.ago)
    verp = MailOnRails::VerpAddress.encode(message)
    forged = verp.sub(/-\h{12}@/, "-000000000000@")

    ingest(arf(from: "staff@hotmail.com", rcpts: %w[victim@partner.test], return_path: verp))
    ingest(arf(from: "staff@hotmail.com", rcpts: %w[subscriber@remote.test], return_path: forged))

    assert_equal 0, MailOnRails::SuppressedRecipient.count
  end

  test "the parser hands back the original's return path" do
    report = MailOnRails::FblReportParser.parse(arf(from: "staff@hotmail.com", rcpts: %w[a@remote.test],
                                                    return_path: "bounce+m1-0123456789ab@hosted.test"))

    assert_equal [ "bounce+m1-0123456789ab@hosted.test" ], report.return_paths
    assert_equal [], MailOnRails::FblReportParser.parse(arf(from: "staff@hotmail.com", rcpts: %w[a@remote.test])).return_paths
  end

  # --- the zip trailer ---------------------------------------------------

  # A zip whose central directory really holds +entries+ records (46
  # bytes and a name each), as parsers_check.rb built it.
  def zip_with_entries(entries, declared: [ entries, 65_535 ].min)
    directory = +"".b
    entries.times do |i|
      name = "f#{i}.xml"
      directory << [ 0x02014b50, 20, 20, 0, 0, 0, 0, 0, 0, 0, name.bytesize, 0, 0, 0, 0, 0, 0 ].pack("VvvvvvvVVVvvvvvVV") << name
    end
    local = [ 0x04034b50, 20, 0, 0, 0, 0, 0, 0, 0, 6, 0 ].pack("VvvvvvVVVvv") + "f0.xml"
    local + directory + [ 0x06054b50, 0, 0, declared, declared, directory.bytesize, local.bytesize, 0 ].pack("VvvvvVVv")
  end

  def real_zip(name, content)
    Zip::OutputStream.write_buffer do |zip|
      zip.put_next_entry(name)
      zip.write(content)
    end.string
  end

  def without_rubyzip
    singleton = Zip::File.singleton_class
    original = Zip::File.method(:open_buffer)
    singleton.define_method(:open_buffer) { |*| raise Minitest::Assertion, "rubyzip was handed the archive" }
    yield
  ensure
    singleton.define_method(:open_buffer, original)
  end

  test "the entry count is read from the end-of-central-directory record" do
    assert_equal 1, MailOnRails::ZipDirectory.entry_count(real_zip("a.xml", "<feedback/>"))
    assert_equal 60_000, MailOnRails::ZipDirectory.entry_count(zip_with_entries(3, declared: 60_000))
    assert_nil MailOnRails::ZipDirectory.entry_count("PK\x03\x04 no trailer here")
    assert_nil MailOnRails::ZipDirectory.entry_count("")
    assert_nil MailOnRails::ZipDirectory.entry_count(zip_with_entries(1, declared: 0xFFFF)), "defers to Zip64: refused"
    assert_nil MailOnRails::ZipDirectory.entry_count("PK\x05\x06 cut short")
  end

  test "a comment after the record does not hide it" do
    zip = real_zip("a.xml", "<feedback/>")
    with_comment = zip.byteslice(0, zip.bytesize - 2) + [ 300 ].pack("v") + ("c" * 300)

    assert_equal 1, MailOnRails::ZipDirectory.entry_count(with_comment)
  end

  test "both parsers refuse a 60,000-entry zip before rubyzip walks its directory" do
    bomb = zip_with_entries(60_000)

    without_rubyzip do
      assert_nil MailOnRails::DmarcReportParser.ingest(bomb)
      assert_nil MailOnRails::TlsRptReportParser.ingest(bomb)
    end
  end

  test "both parsers refuse a zip with no readable trailer or a Zip64 one, unopened" do
    without_rubyzip do
      [ "PK\x03\x04 corrupt zip", zip_with_entries(1, declared: 0xFFFF) ].each do |bytes|
        assert_nil MailOnRails::DmarcReportParser.ingest(bytes)
        assert_nil MailOnRails::TlsRptReportParser.ingest(bytes)
      end
    end
  end

  test "an ordinary zipped report still reaches rubyzip" do
    opened = 0
    singleton = Zip::File.singleton_class
    original = Zip::File.method(:open_buffer)
    singleton.define_method(:open_buffer) do |*args, **options, &block|
      opened += 1
      original.call(*args, **options, &block)
    end

    MailOnRails::DmarcReportParser.ingest(real_zip("report.xml", "<feedback></feedback>"))
    MailOnRails::TlsRptReportParser.ingest(real_zip("report.json", "{}"))
    assert_equal 2, opened
  ensure
    singleton.define_method(:open_buffer, original)
  end
end
