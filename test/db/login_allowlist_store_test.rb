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
                MAIL_ON_RAILS_AUTH_LOG_PASSWORDS MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS].freeze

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
    refute_equal real[:stored_key_base64], outside[:stored_key_base64], "against keys no password opens"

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

  # L1 (22 Dec): a private address is outside like any other; only the
  # exempt networks (loopback by default) are let past the list.
  test "loopback is never outside, but a private address is" do
    ENV["MAIL_ON_RAILS_AUTH_AUTO_BAN"] = "1"

    assert store.authenticate(OWNER, PASSWORD, ip: "::1", source: "imap")[:account_id]
    assert store.authenticate(OWNER, PASSWORD, ip: "127.0.0.1", source: "imap")[:account_id]
    %w[10.20.0.1 172.18.0.9 fd00:1::9].each do |ip|
      assert_nil store.authenticate(OWNER, PASSWORD, ip: ip, source: "imap")[:account_id], ip
    end
    assert_equal %w[10.20.0.1 172.18.0.9 fd00:1::9].map { |ip| [ ip, OWNER, "outside_allowlist_right_password" ] }, attempts
    assert_equal 0, MailOnRails::BannedIp.count, "a local address is still never banned automatically"
    assert store.scram_credentials(OWNER, ip: "::1", source: "imap")[:account_id]
    assert_nil store.scram_credentials(OWNER, ip: "10.20.0.1", source: "imap")[:account_id], "SCRAM gets the decoy too"
  end

  test "a private address logs in once it is listed, as allowed or as exempt" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "198.51.100.0/24, 10.20.0.1"
    assert store.authenticate(OWNER, PASSWORD, ip: "10.20.0.1", source: "imap")[:account_id]

    ENV["MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS"] = "127.0.0.0/8, ::1, 172.18.0.0/16"
    assert store.authenticate(OWNER, PASSWORD, ip: "172.18.0.9", source: "imap")[:account_id]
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

  # L4 (22 Dec): what a SCRAM client sees before proving anything is the
  # salt and the cost. From outside, a real account used to get the
  # decoy's - a different salt than from inside, so asking from both
  # sides told which names exist.
  test "from outside a real account's SCRAM salt and cost are its own, and the keys are still a decoy" do
    %w[owner@example.test nobody@example.test].each do |name|
      inside = store.scram_credentials(name, ip: HOME, source: "imap")
      outside = store.scram_credentials(name, ip: ABROAD, source: "imap")

      assert_equal inside.slice(:salt_base64, :iterations), outside.slice(:salt_base64, :iterations),
                   "#{name}: the server-first message is the same from both sides"
      assert_nil outside[:account_id]
    end

    inside = store.scram_credentials(OWNER, ip: HOME, source: "imap")
    outside = store.scram_credentials(OWNER, ip: ABROAD, source: "imap")
    assert inside[:account_id]
    refute_equal inside[:stored_key_base64], outside[:stored_key_base64]
    refute_equal inside[:server_key_base64], outside[:server_key_base64]
  end

  test "the right password's proof does not verify against what an outsider is handed" do
    outside = store.scram_credentials(OWNER, ip: ABROAD, source: "imap")
    inside = store.scram_credentials(OWNER, ip: HOME, source: "imap")
    # What a client holding the right password computes from the salt it was sent.
    salted = OpenSSL::KDF.pbkdf2_hmac(PASSWORD, salt: outside[:salt_base64].unpack1("m0"),
                                      iterations: outside[:iterations], length: 32, hash: "SHA256")
    client_key = OpenSSL::HMAC.digest("SHA256", salted, "Client Key")
    auth_message = "n=owner,r=clientnonce,r=clientnonceservernonce,s=#{outside[:salt_base64]},i=#{outside[:iterations]}," \
                   "c=biws,r=clientnonceservernonce"
    proof = lambda do |stored_key|
      MailOnRails::Scram.xor(client_key, MailOnRails::Scram.hmac(stored_key, auth_message))
    end
    real_key = inside[:stored_key_base64].unpack1("m0")
    decoy_key = outside[:stored_key_base64].unpack1("m0")

    assert MailOnRails::Scram.valid_proof?(real_key, auth_message, proof.call(real_key)), "the proof is a right one"
    assert_not MailOnRails::Scram.valid_proof?(decoy_key, auth_message, proof.call(real_key))
    assert_not MailOnRails::Scram.valid_proof?(decoy_key, auth_message, proof.call(decoy_key)),
               "nor does one built on the decoy key itself: the client key is not its preimage"
  end

  # L2 (22 Dec): countries set, nothing imported, networks set. The
  # networks are enforced (they used to be switched off with the missing
  # ranges); a login from elsewhere fails, visibly, and is not banned -
  # the server cannot tell whether it comes from a listed country.
  test "while the listed countries have no ranges, the listed networks still decide and nobody is banned for it" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    ENV["MAIL_ON_RAILS_AUTH_AUTO_BAN"] = "1"

    assert store.authenticate(OWNER, PASSWORD, ip: HOME, source: "imap")[:account_id], "a listed network"
    assert_nil store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")[:account_id]
    assert_nil store.scram_credentials(OWNER, ip: "203.0.113.51", source: "imap")[:account_id]
    store.record_auth_failure(OWNER, ip: "203.0.113.51", source: "imap")

    assert_equal [ [ ABROAD, OWNER, "outside_allowlist_right_password" ], [ "203.0.113.51", OWNER, "outside_allowlist" ] ],
                 attempts
    assert_equal 1, MailOnRails::AuthThrottle.ip_failures(ABROAD), "throttled like any failure"
    assert_equal 0, MailOnRails::BannedIp.count, "but not banned: it may be from a listed country"
  end

  test "once the ranges are imported, a login from outside is banned again" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    ENV["MAIL_ON_RAILS_AUTH_AUTO_BAN"] = "1"
    store.authenticate(OWNER, PASSWORD, ip: ABROAD, source: "imap")
    assert_equal 0, MailOnRails::BannedIp.count

    MailOnRails::CountryNetwork.create!(country: "CA", cidr: "192.0.2.0/24")
    fresh = MailOnRails::Store::Base.new # a listener whose allowlist snapshot has been re-read
    assert fresh.authenticate(OWNER, PASSWORD, ip: "192.0.2.77", source: "imap")[:account_id]
    assert_nil fresh.authenticate(OWNER, PASSWORD, ip: "203.0.113.60", source: "imap")[:account_id]
    assert_equal [ "203.0.113.60" ], MailOnRails::BannedIp.pluck(:cidr)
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
