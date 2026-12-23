# frozen_string_literal: true

require_relative "test_helper"
require "mail_on_rails/settings/check"

# The ENV tier is held to the schema like the tiers written by hand: a
# string or address has to pass its setting's rule, and an integer whose
# zero would switch a guard off has a floor.
class EnvValidationTest < Minitest::Test
  Settings = MailOnRails::Settings

  def teardown
    Settings.reset!
  end

  # Fails the test if anything asks the resolver.
  def without_dns
    singleton = Resolv.singleton_class
    original = Resolv.method(:getaddresses)
    singleton.define_method(:getaddresses) { |host| raise "unexpected DNS lookup of #{host}" }
    yield
  ensure
    singleton.define_method(:getaddresses, original)
  end

  # -- floors -----------------------------------------------------------

  test "a zero collateral lookback is refused in every tier" do
    with_env("MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS" => "0") do
      error = assert_raises(MailOnRails::Netserv::Config::Error) { Settings[:honeypot_collateral_days] }
      assert_match(/MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS must be >= 1/, error.message)
    end
    assert_raises(ArgumentError) { Settings.definition(:honeypot_collateral_days).coerce("0") }
    assert_raises(ArgumentError) { Settings.overrides = { honeypot_collateral_days: 0 } }
    assert_equal 7, Settings[:honeypot_collateral_days], "the default is untouched"
  end

  test "a zero connection-history retention is refused in every tier" do
    with_env("MAIL_ON_RAILS_CONN_LOG_RETENTION_DAYS" => "0") do
      assert_raises(MailOnRails::Netserv::Config::Error) { Settings[:conn_log_retention_days] }
    end
    assert_raises(ArgumentError) { Settings.definition(:conn_log_retention_days).coerce(0) }
    assert_equal 90, Settings[:conn_log_retention_days], "the default is untouched"
  end

  test "an unusable database row for a floored setting falls back to the boot value" do
    Settings.store = -> { { "honeypot_collateral_days" => "0" } }

    assert_equal 7, Settings[:honeypot_collateral_days]
  end

  # L7 (22 Dec): the three integers whose zero is not an "off".
  test "a zero attempt-log allowance or retention, or honeypot retention, is refused in every tier" do
    { "MAIL_ON_RAILS_AUTH_LOG_MAX_ROWS_PER_IP" => :auth_log_max_rows_per_ip,
      "MAIL_ON_RAILS_AUTH_LOG_RETENTION_DAYS" => :auth_log_retention_days,
      "MAIL_ON_RAILS_HONEYPOT_RETENTION_DAYS" => :honeypot_retention_days }.each do |variable, name|
      default = Settings.definition(name).default
      with_env(variable => "0") do
        error = assert_raises(MailOnRails::Netserv::Config::Error) { Settings[name] }
        assert_match(/#{variable} must be >= 1/, error.message)
        assert_raises(MailOnRails::Netserv::Config::Error) { Settings.validate_env! }
      end
      assert_raises(ArgumentError) { Settings.definition(name).coerce("0") }
      assert_equal default, Settings[name], "#{name}: the default is untouched"
    end
  end

  test "a zero connection-log allowance stays legal: counters only" do
    with_env("MAIL_ON_RAILS_CONN_LOG_MAX_ROWS_PER_IP" => "0") do
      assert_equal 0, Settings[:conn_log_max_rows_per_ip]
      assert Settings.validate_env!
    end
    assert_match(/0 keeps counters only/, Settings.definition(:conn_log_max_rows_per_ip).desc)
  end

  # L7 (22 Dec): list settings from ENV are held to their rule like every
  # other tier, and the address lists have one. An entry the readers
  # would skip left the list silently shorter than what was written.
  test "an env list that fails its setting's rule is refused at boot, naming the variable" do
    {
      "MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES" => [ :login_allowed_countries, "Canada" ],
      "MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS" => [ :login_allowed_networks, "198.51.100.10/33" ],
      "MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS" => [ :login_allowlist_exempt_networks, "127.0.0.0/8, localhost" ],
      "MAIL_ON_RAILS_HONEYPOT_ALLOWLIST" => [ :honeypot_allowlist, "10.20.0.1/33,garbage" ]
    }.each do |variable, (name, value)|
      with_env(variable => value) do
        error = assert_raises(ArgumentError) { Settings[name] }
        assert_match(/\A#{variable} must be /, error.message)
        boot = assert_raises(MailOnRails::Netserv::Config::Error) { Settings.validate_env! }
        assert_match(/#{variable}/, boot.message)
      end
    end
  end

  test "well-formed env lists are read as before" do
    with_env("MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES" => "ca, US",
             "MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS" => "198.51.100.10 2001:db8:5::/48",
             "MAIL_ON_RAILS_HONEYPOT_ALLOWLIST" => "10.20.0.1,2001:db8:9::/64") do
      assert_equal %w[ca US], Settings[:login_allowed_countries]
      assert_equal %w[198.51.100.10 2001:db8:5::/48], Settings[:login_allowed_networks]
      assert_equal %w[10.20.0.1 2001:db8:9::/64], Settings[:honeypot_allowlist]
      assert Settings.validate_env!
    end
    assert_equal %w[127.0.0.0/8 ::1], Settings[:login_allowlist_exempt_networks]
  end

  test "the address lists are validated in the written tiers too" do
    %i[honeypot_allowlist login_allowed_networks login_allowlist_exempt_networks].each do |name|
      error = assert_raises(ArgumentError) { Settings.definition(name).coerce("10.20.0.1/33,garbage") }
      assert_match(/must be IP addresses or CIDR ranges, got 10.20.0.1\/33/, error.message)
      assert_raises(ArgumentError) { Settings.overrides = { name => [ "not-a-network" ] } }
      assert_equal %w[10.20.0.1 2001:db8::/32], Settings.definition(name).coerce("10.20.0.1, 2001:db8::/32")
    end
  end

  test "an unusable database row for an address list falls back to the boot value" do
    Settings.store = -> { { "honeypot_allowlist" => "10.20.0.1/33" } }

    assert_equal [], Settings[:honeypot_allowlist]
  end

  # -- strings and addresses from ENV -----------------------------------

  test "an env string that fails its setting's rule is refused, naming the variable" do
    {
      "SMTP_VRFY_RESPONSE" => [ :smtp_vrfy_response, "999" ],
      "MAILROOM_DMARC_ENFORCE" => [ :mailroom_dmarc_enforce, "sometimes" ],
      "MAIL_ON_RAILS_MTA_STS_MODE" => [ :mta_sts_mode, "enforced" ],
      "MAIL_ON_RAILS_SMARTHOST_TLS" => [ :smarthost_tls, "plaintext" ],
      "SMTP_HELO_HOST" => [ :smtp_helo_hostname, "mail.example.com\r\nX-Injected: 1" ]
    }.each do |variable, (name, value)|
      with_env(variable => value) do
        error = assert_raises(ArgumentError, variable) { Settings[name] }
        assert_match(/\A#{variable} /, error.message)
      end
    end
  end

  test "valid env strings still read as before" do
    with_env("SMTP_VRFY_RESPONSE" => "502", "MAILROOM_DMARC_ENFORCE" => "log",
             "SMTP_HELO_HOST" => " Mail.Example.COM ", "MAIL_ON_RAILS_HONEYPOT_BANNER" => "anything goes") do
      assert_equal "502", Settings[:smtp_vrfy_response]
      assert_equal "log", Settings[:mailroom_dmarc_enforce]
      assert_equal "mail.example.com", Settings[:smtp_helo_hostname]
      assert_equal "anything goes", Settings.static(:honeypot_banner), "a setting without a rule is not judged"
    end
    with_env("SMTP_HELO_HOST" => "   ") { assert_nil Settings[:smtp_helo_hostname] }
  end

  test "an env scanner address is held to the forbidden ranges and the address shape" do
    [
      [ "SMTP_CLAMAV_ADDR", :smtp_clamav_addr, "169.254.169.254:3310" ],
      [ "SMTP_CLAMAV_ADDR", :smtp_clamav_addr, "clamav:99999" ],
      [ "SMTP_RSPAMD_ADDR", :smtp_rspamd_addr, "ftp://rspamd:11333" ],
      [ "SMTP_RSPAMD_ADDR", :smtp_rspamd_addr, "http://100.100.100.200:11333" ],
      [ "SMTP_RSPAMD_CONTROLLER_ADDR", :smtp_rspamd_controller_addr, "https://169.254.169.254:11334" ],
      [ "SMTP_RSPAMD_CONTROLLER_ADDR", :smtp_rspamd_controller_addr, "http://:11334" ]
    ].each do |variable, name, value|
      with_env(variable => value) do
        without_dns { assert_raises(ArgumentError, value) { Settings[name] } }
      end
    end
  end

  # A boot must not wait on, or be decided by, the resolver: the hostname
  # lookup belongs to the settings UI tier.
  test "an env scanner hostname is checked for shape only, without a DNS lookup" do
    without_dns do
      with_env("SMTP_CLAMAV_ADDR" => "mail_on_rails-clamav:3310", "SMTP_RSPAMD_ADDR" => "rspamd:11333",
               "SMTP_RSPAMD_CONTROLLER_ADDR" => "https://rspamd.internal:11334") do
        assert_equal "mail_on_rails-clamav:3310", Settings[:smtp_clamav_addr]
        assert_equal "rspamd:11333", Settings[:smtp_rspamd_addr]
        assert_equal "https://rspamd.internal:11334", Settings[:smtp_rspamd_controller_addr]
        assert Settings.validate_env!
      end
      with_env("SMTP_CLAMAV_ADDR" => "not a host:3310") do
        assert_raises(ArgumentError) { Settings[:smtp_clamav_addr] }
      end
    end
  end

  # The value the deploy template ships has to be writable from the UI too.
  test "a container-style hostname with an underscore passes the database tier" do
    singleton = Resolv.singleton_class
    original = Resolv.method(:getaddresses)
    singleton.define_method(:getaddresses) { |_host| [ "172.18.0.5" ] }

    assert_equal "mail_on_rails-clamav:3310", Settings.definition(:smtp_clamav_addr).coerce("mail_on_rails-clamav:3310")
    assert_raises(ArgumentError) { Settings.definition(:smtp_helo_hostname).coerce("mail_on_rails.example.com") }
  ensure
    singleton.define_method(:getaddresses, original)
  end

  test "the env verdict follows the variable when it changes" do
    with_env("SMTP_VRFY_RESPONSE" => "999") { assert_raises(ArgumentError) { Settings[:smtp_vrfy_response] } }
    with_env("SMTP_VRFY_RESPONSE" => "502") { assert_equal "502", Settings[:smtp_vrfy_response] }
    with_env("SMTP_VRFY_RESPONSE" => "999") { assert_raises(ArgumentError) { Settings[:smtp_vrfy_response] } }
  end

  test "validate_env! fails the boot on a bad env string with the config error class" do
    with_env("SMTP_VRFY_RESPONSE" => "999") do
      error = assert_raises(MailOnRails::Netserv::Config::Error) { Settings.validate_env! }
      assert_match(/SMTP_VRFY_RESPONSE must be 252 or 502, got "999"/, error.message)
    end
    assert Settings.validate_env!
  end

  test "check reports a bad env string as an error" do
    with_env("MAILROOM_DMARC_ENFORCE" => "sometimes") do
      check = Settings::Check.new

      assert_not check.ok?
      assert(check.errors.any? { |error| error.include?("MAILROOM_DMARC_ENFORCE") }, check.errors.inspect)
    end
  end
end
