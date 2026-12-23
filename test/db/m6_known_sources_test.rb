# frozen_string_literal: true

require_relative "test_helper"
require "mail_on_rails/netserv/known_sources"

# Store::Base#known_sources (M6, 22 Dec): what the listeners' connection
# caps keep room for. A successful login earns the kept share; delivering
# mail earns the ordinary per-address cap and nothing more; failing,
# idling or logging in to a canary earns nothing.
class M6KnownSourcesTest < DbSuite::TestCase
  def setup
    super
    ENV.delete("MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS")
  end

  def teardown
    ENV.delete("MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS")
  end

  def store = @store ||= MailOnRails::Store::Base.new

  def closed(ip:, user: nil, messages: nil, protocol: "imap", closed_at: Time.current)
    store.record_closed_connection(protocol: protocol, ip: ip, port: 993, user: user, messages: messages,
                                   connected_at: closed_at - 60, closed_at: closed_at, duration_seconds: 60)
  end

  def open_connections(rows)
    store.sync_ops_state(
      listener: { listener_id: "L1", protocol: "imap", pid: 1, hostname: "h", ports: [ 993 ],
                  max_connections: 100, ready: true, started_at: Time.current },
      connections: rows.each_with_index.map { |row, i| { connection_id: i + 1, port: 993, connected_at: Time.current }.merge(row) }
    )
  end

  test "logins and deliveries are listed by throttle key, each in its own list" do
    closed(ip: "198.51.100.7", user: "owner@example.test")
    closed(ip: "2001:db8:1:2::10", user: "owner@example.test")
    closed(ip: "192.0.2.25", messages: 2, protocol: "smtp")
    closed(ip: "203.0.113.1")                      # connected and left
    closed(ip: "203.0.113.2", messages: 0, protocol: "smtp")

    known = store.known_sources

    assert_equal [ "198.51.100.7", "2001:db8:1:2::/64" ], known[:logins].sort
    assert_equal [ "192.0.2.25" ], known[:deliveries]
  end

  test "sessions that are open right now count like closed ones" do
    open_connections([ { peer_ip: "198.51.100.8", user: "owner@example.test" },
                       { peer_ip: "192.0.2.26", messages: 1 },
                       { peer_ip: "203.0.113.3" } ])

    known = store.known_sources

    assert_equal [ "198.51.100.8" ], known[:logins]
    assert_equal [ "192.0.2.26" ], known[:deliveries]
  end

  test "a canary login earns nothing, closed or open" do
    MailOnRails::EmailAccount.create!(email: "canary@example.test", password: "correct-horse-battery", honeypot: true)
    closed(ip: "203.0.113.66", user: "canary@example.test")
    open_connections([ { peer_ip: "203.0.113.67", user: "canary@example.test" } ])

    assert_equal [], store.known_sources[:logins]
  end

  test "evidence older than honeypot_collateral_days is gone" do
    ENV["MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS"] = "7"
    closed(ip: "198.51.100.7", user: "owner@example.test", closed_at: 8.days.ago)
    closed(ip: "192.0.2.25", messages: 1, protocol: "smtp", closed_at: 8.days.ago)
    closed(ip: "198.51.100.9", user: "owner@example.test", closed_at: 6.days.ago)

    assert_equal({ logins: [ "198.51.100.9" ], deliveries: [] }, store.known_sources)
  end

  test "the lists feed Netserv::KnownSources as they are" do
    closed(ip: "198.51.100.7", user: "owner@example.test")
    closed(ip: "192.0.2.25", messages: 1, protocol: "smtp")
    known = MailOnRails::Netserv::KnownSources.new(store).tap(&:refresh!)

    assert_equal :trusted, known.standing("198.51.100.7")
    assert_equal :known, known.standing("192.0.2.25")
    assert_nil known.standing("203.0.113.1")
  end

  test "a database problem returns the error hash, which keeps the reader's last good lists" do
    original = MailOnRails::ClosedConnection.method(:login_sources)
    MailOnRails::ClosedConnection.define_singleton_method(:login_sources) { |**| raise ActiveRecord::StatementInvalid, "boom" }

    assert_equal :internal, store.known_sources[:code]
  ensure
    MailOnRails::ClosedConnection.define_singleton_method(:login_sources, original)
  end
end
