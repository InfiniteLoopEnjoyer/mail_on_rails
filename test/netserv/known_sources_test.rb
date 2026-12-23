# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/netserv/known_sources"

# Netserv::KnownSources (M6, 22 Dec): the standing the connection cap
# reads for a peer. Logged in lately, an allowed network or a local
# address is :trusted; delivered mail only is :known; anyone else has
# none. Every way it can fail leaves all sources :trusted - the caps as
# they were before the split.
class KnownSourcesTest < Minitest::Test
  Known = MailOnRails::Netserv::KnownSources

  class FakeStore
    attr_accessor :lists, :reads

    def initialize(lists) = (@lists, @reads = lists, 0)

    def known_sources
      @reads += 1
      raise @lists if @lists.is_a?(Exception)

      @lists
    end
  end

  def setup
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")
    MailOnRails::Settings.reset!
  end

  def teardown = setup

  def known(logins: [], deliveries: [], ttl: 0)
    @store = FakeStore.new({ logins: logins, deliveries: deliveries })
    Known.new(@store, ttl: ttl).tap(&:refresh!)
  end

  test "a source that logged in is trusted, one that only delivered is known, a stranger is neither" do
    list = known(logins: [ "198.51.100.7", "2001:db8:1:2::/64" ], deliveries: [ "192.0.2.25" ])

    assert_equal :trusted, list.standing("198.51.100.7")
    assert_equal :trusted, list.standing("::ffff:198.51.100.7"), "a v4-mapped peer is its IPv4 address"
    assert_equal :trusted, list.standing("2001:db8:1:2:aaaa::9"), "IPv6 by its /64, like every per-source control"
    assert_equal :known, list.standing("192.0.2.25")
    assert_nil list.standing("203.0.113.1")
    assert_nil list.standing("2001:db8:1:3::9")
    assert_nil list.standing("?"), "an address that cannot be read has no standing"
    assert_nil list.standing(nil)
  end

  test "login_allowed_networks and local addresses are trusted without any history" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "198.51.100.0/24,2001:db8:9::/48"
    list = known

    assert_equal :trusted, list.standing("198.51.100.200")
    assert_equal :trusted, list.standing("2001:db8:9:1::1")
    %w[127.0.0.1 10.20.0.1 172.18.0.9 ::1 fd00:1::5].each { |ip| assert_equal :trusted, list.standing(ip), ip }
    assert_nil list.standing("203.0.113.1")
  end

  test "a changed network list is picked up on the next pull" do
    list = known
    assert_nil list.standing("198.51.100.200")

    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "198.51.100.0/24"
    assert list.pull
    assert_equal :trusted, list.standing("198.51.100.200")
  end

  test "a store without the method, or one that has not answered yet, leaves everyone trusted" do
    assert_equal :trusted, Known.new(Object.new).tap(&:refresh!).standing("203.0.113.1")

    store = FakeStore.new({ error: "PG::ConnectionBad", code: :internal })
    list = Known.new(store, ttl: 0).tap(&:refresh!)
    assert_not list.loaded?
    assert_equal :trusted, list.standing("203.0.113.1")
    assert_equal :trusted, list.standing(nil)
  end

  test "a store error keeps the last good lists" do
    list = known(logins: [ "198.51.100.7" ])
    @store.lists = { error: "PG::ConnectionBad", code: :internal }
    list.pull
    assert_equal :trusted, list.standing("198.51.100.7")
    assert_nil list.standing("203.0.113.1")

    @store.lists = RuntimeError.new("boom")
    list.pull
    assert_equal :trusted, list.standing("198.51.100.7")
  end

  test "pull reads the store once per ttl" do
    list = known(ttl: 60)

    assert_not list.pull
    assert_equal 1, @store.reads
  end

  test "this listener's own logged-in sessions are trusted from the next tick" do
    list = known
    assert_nil list.standing("203.0.113.40")

    list.observe([ { peer_ip: "203.0.113.40", user: "owner@example.test" }, { peer_ip: "203.0.113.41", user: nil },
                   { peer_ip: nil, user: "x@example.test" } ])
    assert_equal :trusted, list.standing("203.0.113.40")
    assert_nil list.standing("203.0.113.41"), "a session that has not logged in earns nothing"

    list.observe([])
    assert_nil list.standing("203.0.113.40"), "and only while it is open (history takes over from there)"
  end
end
