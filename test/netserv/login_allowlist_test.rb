# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/netserv/login_allowlist"

# The login allowlist (login_allowed_countries / login_allowed_networks):
# whose logins fail for where they come from. The snapshot machinery is
# the Denylist's and is tested there; this covers what is different - an
# empty list is "off", local peers always pass. What a refusal does to a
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

  test "local and private peers always pass" do
    list = allowlist([ "198.51.100.0/24" ])

    %w[127.0.0.1 10.1.2.3 172.18.0.1 192.168.1.20 100.64.0.9 ::1 fd00:1234::5].each do |ip|
      assert_not list.refuses?(ip), "#{ip} is local"
    end
    assert_not list.refuses?(nil)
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
