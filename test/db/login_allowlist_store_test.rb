# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

# A login from outside the login allowlist (login_allowed_countries /
# login_allowed_networks) as the store adjudicates it: it fails whatever
# the password, and - the reason it is not simply dropped at accept - it
# is throttled, logged and banned like any failed login, so the admin
# pages keep showing who tried and from where.
class LoginAllowlistStoreTest < DbSuite::TestCase
  OWNER = "owner@example.test"
  PASSWORD = "correct-horse-battery"
  HOME = "198.51.100.7"     # inside the allowed network
  ABROAD = "203.0.113.50"   # outside it
  ENV_KEYS = %w[MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS
                MAIL_ON_RAILS_AUTH_AUTO_BAN MAIL_ON_RAILS_AUTH_AUTO_BAN_FAILURES
                MAIL_ON_RAILS_AUTH_LOG_PASSWORDS].freeze

  def setup
    super
    ENV_KEYS.each { |key| ENV.delete(key) }
    MailOnRails::Settings.reset!
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "198.51.100.0/24"
    @min_cost = ActiveModel::SecurePassword.min_cost
    ActiveModel::SecurePassword.min_cost = true
    MailOnRails::EmailAccount.create!(email: OWNER, password: PASSWORD)
  end

  def teardown
    ENV_KEYS.each { |key| ENV.delete(key) }
    MailOnRails::Settings.reset!
    ActiveModel::SecurePassword.min_cost = @min_cost
  end

  def store = @store ||= MailOnRails::Store::Base.new

  def attempts = MailOnRails::AuthAttempt.order(:id).pluck(:ip, :username, :outcome)

  def captured_log
    io = StringIO.new
    original = MailOnRails.logger
    MailOnRails.logger = ActiveSupport::Logger.new(io)
    yield
    io.string
  ensure
    MailOnRails.logger = original
  end

  test "the right password works from inside the allowlist" do
    result = store.authenticate(OWNER, PASSWORD, ip: HOME, source: "imap")

    assert result[:account_id]
    assert_empty attempts
    assert_equal 0, MailOnRails::AuthThrottle.ip_failures(HOME)
  end

  test "the right password from outside fails like a wrong one, and is logged as what it was" do
    result = nil
    log = captured_log { result = store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap") }

    assert_nil result[:account_id]
    assert_nil result[:email]
    assert_not result[:throttled], "the answer is a wrong password's, nothing else"
    assert_equal [ [ ABROAD, OWNER, "outside_allowlist_right_password" ] ], attempts
    assert_equal 1, MailOnRails::AuthThrottle.ip_failures(ABROAD), "it counts as a failure"
    assert_match(/outside the login allowlist, and the password was right/, log)
  end

  test "a working password is never kept in the attempt log" do
    ENV["MAIL_ON_RAILS_AUTH_LOG_PASSWORDS"] = "1"

    store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")
    store.authenticate(OWNER, "a-guess", ip: "203.0.113.51", source: "imap")

    kept = MailOnRails::AuthAttempt.order(:id).map { |row| [ row.outcome, row.password ] }
    assert_equal [ [ "outside_allowlist_right_password", nil ], [ "outside_allowlist", "a-guess" ] ], kept
  end

  test "a wrong password or an unknown name from outside is logged as outside" do
    store.authenticate(OWNER, "nope", ip: ABROAD, source: "smtp")
    store.authenticate("nobody@example.test", "nope", ip: "203.0.113.51", source: "smtp")

    assert_equal [ [ ABROAD, OWNER, "outside_allowlist" ], [ "203.0.113.51", "nobody@example.test", "outside_allowlist" ] ],
                 attempts
  end

  test "a wrong password from inside is an ordinary failure" do
    store.authenticate(OWNER, "nope", ip: HOME, source: "imap")

    assert_equal [ [ HOME, OWNER, "bad_credentials" ] ], attempts
  end

  test "with auto-ban on, a login from outside bans its address, with a note that says why" do
    ENV["MAIL_ON_RAILS_AUTH_AUTO_BAN"] = "1"

    store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")
    store.authenticate(OWNER, "nope", ip: HOME, source: "imap")

    bans = MailOnRails::BannedIp.order(:id).pluck(:cidr, :source, :note)
    assert_equal [ [ ABROAD, "auth_failure", "auto: imap login from outside the allowlist as #{OWNER}" ],
                   [ HOME, "auth_failure", "auto: failed imap login as #{OWNER}" ] ], bans
  end

  test "with auto-ban off, a login from outside is logged but not banned" do
    store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")

    assert_equal 1, attempts.size
    assert_equal 0, MailOnRails::BannedIp.count
  end

  test "SCRAM from outside is handed decoy material, and its failure is logged and banned as outside" do
    ENV["MAIL_ON_RAILS_AUTH_AUTO_BAN"] = "1"
    real = store.scram_credentials(OWNER, ip: HOME, source: "imap")
    outside = store.scram_credentials(OWNER, ip: ABROAD, source: "imap", reserve: true)

    assert real[:account_id]
    assert_nil outside[:account_id], "no account behind the material"
    assert outside[:salt_base64], "but the exchange still goes ahead"
    refute_equal real[:salt_base64], outside[:salt_base64]

    store.record_auth_failure(OWNER, ip: ABROAD, source: "imap", reservation: outside[:reservation])

    assert_equal [ [ ABROAD, OWNER, "outside_allowlist" ] ], attempts
    assert_equal [ "auto: imap login from outside the allowlist as #{OWNER}" ], MailOnRails::BannedIp.pluck(:note)
  end

  test "a canary account still opens from anywhere" do
    MailOnRails::EmailAccount.create!(email: "canary@example.test", password: "secret123", honeypot: true)

    result = store.authenticate("canary@example.test", "secret123", ip: ABROAD, source: "imap")

    assert result[:account_id]
    assert result[:honeypot]
    assert store.scram_credentials("canary@example.test", ip: ABROAD, source: "imap")[:account_id]
  end

  test "local and private peers are never outside" do
    assert store.authenticate(OWNER, PASSWORD, ip: "172.18.0.1", source: "imap")[:account_id]
    assert store.authenticate(OWNER, PASSWORD, ip: "::1", source: "imap")[:account_id]
  end

  test "with no allowlist set, anywhere is fine" do
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")

    assert store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")[:account_id]
  end

  test "countries whose ranges are not imported yet refuse nobody" do
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"

    assert store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")[:account_id]
  end

  test "an imported country decides" do
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    MailOnRails::CountryNetwork.create!(country: "CA", cidr: "198.51.100.0/24")

    assert store.authenticate(OWNER, PASSWORD, ip: HOME, source: "imap")[:account_id]
    assert_nil store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")[:account_id]
  end

  test "a broken allowlist read leaves logins to the password" do
    broken = MailOnRails::Store::Base.new
    broken.define_singleton_method(:login_allowed_cidrs) { raise "database on fire" }
    broken.define_singleton_method(:login_allowed_cidrs_stamp) { raise "database on fire" }

    assert broken.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")[:account_id]
  end
end
