# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/netserv/login_allowlist"

# The login allowlist (login_allowed_countries / login_allowed_networks):
# whose logins fail for where they come from. The snapshot machinery is
# the Denylist's and is tested there; this covers what is different - an
# empty list is "off", and only the exempt networks (loopback) always pass. What a refusal does to a
# login is the store's business (test/db/login_allowlist_store_test.rb).
class LoginAllowlistTest < Minitest::Test
  class FakeStore
    attr_accessor :cidrs

    def initialize(cidrs = []) = @cidrs = cidrs
    def login_allowed_cidrs = @cidrs
  end

  def allowlist(cidrs)
    @store = FakeStore.new(cidrs)
    MailOnRails::Netserv::LoginAllowlist.new(@store, ttl: 0).tap(&:refresh!)
  end

  test "an empty list refuses nobody" do
    list = allowlist([])

    assert list.empty?
    assert_not list.refuses?("203.0.113.7")
    assert_not list.refuses?("2001:db8::1")
  end

  test "a store without the method leaves the feature off" do
    list = MailOnRails::Netserv::LoginAllowlist.new(Object.new)
    list.refresh!

    assert_not list.refuses?("203.0.113.7")
  end

  test "an address outside the listed networks is refused, one inside is not" do
    list = allowlist([ "198.51.100.0/24", "203.0.113.7", "2001:db8:1::/48" ])

    assert_not list.refuses?("198.51.100.200")
    assert_not list.refuses?("203.0.113.7")
    assert_not list.refuses?("2001:db8:1:2::3")
    assert_not list.refuses?("::ffff:198.51.100.9"), "a v4-mapped peer is its IPv4 address"
    assert list.refuses?("203.0.113.8")
    assert list.refuses?("192.0.2.1")
    assert list.refuses?("2001:db8:2::1")
    assert list.refuses?("?"), "an address that cannot be placed is not on the list"
  end

  # L1 (22 Dec): only loopback is exempt by default. Every local address
  # used to be, which put a neighbouring container, a tunnel endpoint and
  # the host itself inside the allowlist whatever it listed.
  test "loopback always passes; private and container addresses are outside like any other" do
    list = allowlist([ "198.51.100.0/24" ])

    %w[127.0.0.1 127.8.9.10 ::1 ::ffff:127.0.0.1].each { |ip| assert_not list.refuses?(ip), "#{ip} is loopback" }
    %w[10.20.0.1 172.18.0.1 172.18.0.9 192.168.1.20 100.64.3.4 fd00:1234::5 fe80::1 ::ffff:10.20.0.1].each do |ip|
      assert list.refuses?(ip), "#{ip} is private, not exempt"
    end
    assert_not list.refuses?(nil)
  end

  test "a private address the operator lists as allowed logs in" do
    list = allowlist([ "198.51.100.0/24", "10.20.0.1" ])

    assert_not list.refuses?("10.20.0.1")
    assert list.refuses?("10.20.0.2")
  end

  test "login_allowlist_exempt_networks is the exemption, read live" do
    list = allowlist([ "198.51.100.0/24" ])
    assert list.refuses?("172.18.0.1")

    ENV["MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS"] = "172.18.0.0/16, fd00:1234::/64"
    assert_not list.refuses?("172.18.0.1"), "the proxy's network, listed by the operator"
    assert_not list.refuses?("fd00:1234::5")
    assert list.refuses?("127.0.0.1"), "a value set here replaces the default"
    assert list.refuses?("203.0.113.8")
  ensure
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS")
  end

  test "a store error keeps the last good list" do
    list = allowlist([ "198.51.100.0/24" ])
    @store.cidrs = { error: "PG::ConnectionBad", code: :internal }
    list.pull

    assert list.refuses?("203.0.113.8")
    assert_not list.refuses?("198.51.100.1")
  end

  test "the list going empty turns the feature off again" do
    list = allowlist([ "198.51.100.0/24" ])
    @store.cidrs = []
    list.pull

    assert_not list.refuses?("203.0.113.8")
  end
end
