# frozen_string_literal: true

require_relative "test_helper"
require "stringio"
require "mail_on_rails/netserv/denylist"

# BannedIp's canonical CIDR form, and that every spelling of a ban matches
# the peers it names on every surface (covering, banned_cidrs).
class BannedIpTest < DbSuite::TestCase
  def store = @store ||= MailOnRails::Store::Base.new

  test "host entries store bare, ranges store the masked network with its prefix" do
    assert_equal "1.2.3.4", MailOnRails::BannedIp.canonicalize("1.2.3.4/32")
    assert_equal "1.2.3.0/24", MailOnRails::BannedIp.canonicalize(" 1.2.3.4/24 ")
    assert_equal "2001:db8::1", MailOnRails::BannedIp.canonicalize("2001:DB8:0:0:0:0:0:1/128")
    assert_equal "2001:db8::/32", MailOnRails::BannedIp.canonicalize("2001:db8:1::/32")
    assert_raises(IPAddr::Error) { MailOnRails::BannedIp.canonicalize("not an address") }
  end

  # I1: a v4-mapped spelling used to be stored as IPv6 and could never
  # match - peers are unmapped on every surface, and cross-family CIDRs
  # never match by design. It is stored as the IPv4 it names.
  test "a v4-mapped address or range is stored as native IPv4 and matches IPv4 peers" do
    assert_equal "1.2.3.4", MailOnRails::BannedIp.canonicalize("::ffff:1.2.3.4")
    assert_equal "1.2.3.4", MailOnRails::BannedIp.canonicalize("::ffff:1.2.3.4/128")
    assert_equal "1.2.3.0/24", MailOnRails::BannedIp.canonicalize("::ffff:1.2.3.0/120")
    assert_equal "1.2.3.0/24", MailOnRails::BannedIp.canonicalize("::FFFF:102:304/120"), "hex spelling too"

    host = MailOnRails::BannedIp.create!(cidr: "::ffff:203.0.113.7", source: "manual")
    range = MailOnRails::BannedIp.create!(cidr: "::ffff:198.51.100.0/120", source: "manual")
    assert_equal %w[198.51.100.0/24 203.0.113.7], [ range.cidr, host.cidr ]

    assert_equal host, MailOnRails::BannedIp.covering("203.0.113.7")
    assert_equal host, MailOnRails::BannedIp.covering("::ffff:203.0.113.7")
    assert_equal range, MailOnRails::BannedIp.covering("198.51.100.200")
    assert_nil MailOnRails::BannedIp.covering("198.51.101.1")
    assert_equal %w[198.51.100.0/24 203.0.113.7], store.banned_cidrs.sort

    denylist = MailOnRails::Netserv::Denylist.new(store).tap(&:refresh!)
    assert denylist.banned?("203.0.113.7")
    assert denylist.banned?("::ffff:198.51.100.9")
  end

  test "a mapped range is held to the IPv4 breadth floor" do
    row = MailOnRails::BannedIp.new(cidr: "::ffff:0.0.0.0/100", source: "manual")
    assert_not row.valid?
    assert_match(/too broad/, row.errors[:cidr].first)
  end

  test "the mapped and native spellings are one row" do
    MailOnRails::BannedIp.create!(cidr: "203.0.113.7", source: "manual")
    dup = MailOnRails::BannedIp.new(cidr: "::ffff:203.0.113.7", source: "manual")
    assert_not dup.valid?
  end

  # -- covering as an indexed lookup (M4) -----------------------------------

  test "covering finds a ban of any prefix length, and the broadest when several cover" do
    host = MailOnRails::BannedIp.create!(cidr: "203.0.113.7", source: "manual")
    odd = MailOnRails::BannedIp.create!(cidr: "198.51.100.64/27", source: "manual")
    v6_64 = MailOnRails::BannedIp.create!(cidr: "2001:db8:1:2::/64", source: "auth_failure")
    v6_48 = MailOnRails::BannedIp.create!(cidr: "2001:db8:1::/48", source: "manual")
    v6_odd = MailOnRails::BannedIp.create!(cidr: "2a01:4f8:c0c::/47", source: "manual")
    v6_host = MailOnRails::BannedIp.create!(cidr: "2001:DB8:9:0:0:0:0:1", source: "manual")
    drop = MailOnRails::BannedIp.new(cidr: "2400::/12", source: "spamhaus_drop").tap(&:save!)

    assert_equal host, MailOnRails::BannedIp.covering("203.0.113.7")
    assert_equal odd, MailOnRails::BannedIp.covering("198.51.100.95")
    assert_nil MailOnRails::BannedIp.covering("198.51.100.96")
    assert_equal v6_48, MailOnRails::BannedIp.covering("2001:db8:1:2::5"), "the /48, not the /64 inside it"
    assert_equal v6_48, MailOnRails::BannedIp.covering("2001:db8:1:ffff::5")
    assert_equal v6_odd, MailOnRails::BannedIp.covering("2a01:4f8:c0d:1::1")
    assert_equal v6_host, MailOnRails::BannedIp.covering("2001:db8:9::1")
    assert_equal drop, MailOnRails::BannedIp.covering("240f::1")
    assert_nil MailOnRails::BannedIp.covering("2001:db8:2::1")
    assert_nil MailOnRails::BannedIp.covering("not an address")
    assert_nil MailOnRails::BannedIp.covering(nil)
    assert_equal v6_64.cidr, MailOnRails::BannedIp.where(id: v6_64.id).sole.cidr
  end

  test "covering answers for a range too: only a ban that contains all of it" do
    wide = MailOnRails::BannedIp.create!(cidr: "198.51.100.0/24", source: "manual")
    MailOnRails::BannedIp.create!(cidr: "203.0.113.7", source: "manual")

    assert_equal wide, MailOnRails::BannedIp.covering("198.51.100.128/25")
    assert_nil MailOnRails::BannedIp.covering("203.0.113.0/24"), "a host ban inside a range does not cover the range"
  end

  # Strangers add rows under an automatic ban setting, and this runs on
  # every failed login and every web sign-in.
  # What the web sign-in needs (22 Dec): it has a throttle of its own, and
  # may honour only the bans an operator decided on.
  test "covering can be asked about bans no setting wrote, or about the automatic ones" do
    MailOnRails::BannedIp.create!(cidr: "203.0.113.5", source: "auth_failure", note: "auto: failed imap login")
    MailOnRails::BannedIp.create!(cidr: "198.51.100.0/24", source: "manual")
    MailOnRails::BannedIp.insert_all([ { cidr: "192.0.2.0/24", source: "spamhaus_drop", created_at: Time.current,
                                         updated_at: Time.current } ])
    MailOnRails::BannedIp.create!(cidr: "192.0.2.7", source: "idle_scanner")
    covering = MailOnRails::BannedIp.method(:covering)

    assert_nil covering.call("203.0.113.5", automatic: false), "an automatic ban alone"
    assert_equal "auth_failure", covering.call("203.0.113.5", automatic: true).source
    assert_equal "auth_failure", covering.call("203.0.113.5").source, "the default still asks about every ban"
    assert_equal "manual", covering.call("198.51.100.9", automatic: false).source
    assert_nil covering.call("198.51.100.9", automatic: true)
    assert_equal "spamhaus_drop", covering.call("192.0.2.7", automatic: false).source, "the imported list is nobody's setting"
    assert_equal "idle_scanner", covering.call("192.0.2.7", automatic: true).source
    assert_nil MailOnRails::BannedIp.manual.covering("192.0.2.7"), "one source exactly: the scopes"
    assert_equal "manual", MailOnRails::BannedIp.manual.covering("198.51.100.9").source
    assert_nil covering.call("garbage", automatic: false)
  end

  test "covering never loads the table" do
    now = Time.current
    MailOnRails::BannedIp.insert_all(Array.new(500) do |i|
      { cidr: "2001:db8:#{(i + 16).to_s(16)}:1::/64", source: "auth_failure", created_at: now, updated_at: now }
    end)
    hit = MailOnRails::BannedIp.create!(cidr: "192.0.2.0/24", source: "manual")

    loaded = 0
    queries = []
    counter = ActiveSupport::Notifications.subscribe("instantiation.active_record") { |*, payload| loaded += payload[:record_count] }
    sql = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| queries << payload[:sql] }
    begin
      assert_equal hit, MailOnRails::BannedIp.covering("192.0.2.77")
      assert_nil MailOnRails::BannedIp.covering("2001:db8:ffff::1")
      assert MailOnRails::BannedIp.covering("2001:db8:20:1::9")
    ensure
      ActiveSupport::Notifications.unsubscribe(counter)
      ActiveSupport::Notifications.unsubscribe(sql)
    end

    assert_equal 2, loaded, "only the rows that cover were read"
    assert_equal 3, queries.grep(/banned_ips/).size, "one query per lookup"
  end

  test "the denylist fingerprint moves with every kind of change to the list" do
    stamps = [ store.banned_cidrs_stamp ]
    a = MailOnRails::BannedIp.create!(cidr: "203.0.113.7", source: "manual")
    stamps << store.banned_cidrs_stamp
    b = MailOnRails::BannedIp.create!(cidr: "203.0.113.8", source: "manual")
    stamps << store.banned_cidrs_stamp
    a.destroy!
    stamps << store.banned_cidrs_stamp
    b.update_columns(updated_at: 1.hour.from_now)
    stamps << store.banned_cidrs_stamp

    stamps.each { |stamp| assert_kind_of Array, stamp }
    assert_equal stamps.size, stamps.uniq.size, stamps.inspect
    assert_equal stamps.last, store.banned_cidrs_stamp, "and holds still when nothing changes"
  end

  # -- automatic rows are bounded (M4) --------------------------------------

  def stubbed(receiver, name, body)
    original = receiver.method(name)
    receiver.define_singleton_method(name, &body)
    yield
  ensure
    receiver.define_singleton_method(name, original)
  end

  def probe_ban(ip)
    MailOnRails::BannedIp.auto_ban_for_probe(ip: ip, protocol: "smtp", trigger: "garbage", signature: "control_bytes")
  end

  def cidrs(scope = MailOnRails::BannedIp) = scope.order(:id).pluck(:cidr)

  # Scales the folding rules down: +threshold+ /64 bans in a /48 trigger
  # a fold, +spread+ /56s must be involved before the /48 itself goes (a
  # /56 is folded on its own from threshold / spread /64s).
  def folding(threshold:, spread:, &block)
    stubbed(MailOnRails::BannedIp, :collapse_threshold, -> { threshold }) do
      stubbed(MailOnRails::BannedIp, :collapse_spread, -> { spread }, &block)
    end
  end

  # Automatic /64 bans as earlier failed logins left them.
  def seed_bans(cidrs, source: "auth_failure", at: Time.current)
    rows = cidrs.map { |cidr| { cidr: cidr, source: source, note: "auto: failed imap login", created_at: at, updated_at: at } }
    rows.each_slice(500) { |slice| MailOnRails::BannedIp.insert_all(slice) }
  end

  # -- L3 (22 Dec): /64 bans fold per /56 first --------------------------

  test "all 256 /64s of one /56 fold into that /56, never into the /48 around it" do
    seed_bans((0x100..0x1fe).map { |i| "2001:db8:1:#{i.to_s(16)}::/64" })
    assert_equal 255, MailOnRails::BannedIp.count

    folded = probe_ban("2001:db8:1:1ff::1")

    assert_equal "2001:db8:1:100::/56", folded.cidr, "the caller is told what is banned now"
    assert_equal [ "2001:db8:1:100::/56" ], cidrs
    assert_match(%r{\Aauto: 256 banned /64s in this /56 folded into one ban \(last - control bytes on smtp\)}, folded.note)
    assert_nil MailOnRails::BannedIp.covering("2001:db8:1:77::5"), "a neighbouring customer in the same /48 is not banned"
    assert_nil probe_ban("2001:db8:1:1aa::9"), "the /56 is covered: no further rows"
  end

  test "one /56's bans and a few stray /64s elsewhere in the /48 still stop at the /56" do
    seed_bans((0x100..0x1ef).map { |i| "2001:db8:1:#{i.to_s(16)}::/64" })              # 240 in one /56
    seed_bans((2..16).map { |i| "2001:db8:1:#{(i * 0x100).to_s(16)}::/64" })          # 15 strays, one per /56

    probe_ban("2001:db8:1:1ff::1")

    assert_equal 1, MailOnRails::BannedIp.folded.count
    assert_equal "2001:db8:1:100::/56", MailOnRails::BannedIp.folded.sole.cidr
    assert_equal 16, MailOnRails::BannedIp.count, "the strays keep their own rows"
    assert_empty cidrs.grep(%r{/48})
  end

  test "the /48 is banned once the folded /56s in it number the spread" do
    manual = MailOnRails::BannedIp.create!(cidr: "2001:db8:1:aa00::/64", source: "manual", note: "by hand")
    folding(threshold: 8, spread: 4) do
      probe_ban("2001:db8:2:1::1") # a neighbouring /48: not counted, not touched
      seed_bans(%w[2001:db8:1:100::/64 2001:db8:1:101::/64 2001:db8:1:102::/64
                   2001:db8:1:200::/64 2001:db8:1:201::/64 2001:db8:1:202::/64 2001:db8:1:300::/64])
      folded = probe_ban("2001:db8:1:301::7")

      assert_equal "2001:db8:1:300::/56", folded.cidr
      assert_equal %w[2001:db8:1:100::/56 2001:db8:1:200::/56 2001:db8:1:300::/56],
                   MailOnRails::BannedIp.folded.order(:cidr).pluck(:cidr), "three /56s are not yet the site"

      seed_bans(%w[2001:db8:1:400::/64 2001:db8:1:401::/64 2001:db8:1:500::/64 2001:db8:1:600::/64
                   2001:db8:1:700::/64 2001:db8:1:800::/64 2001:db8:1:900::/64])
      folded = probe_ban("2001:db8:1:a00::7")

      assert_equal "2001:db8:1::/48", folded.cidr, "the fourth /56 makes it the whole /48's operator"
      assert_equal "protocol_abuse", folded.source
      assert_match(%r{\Aauto: 4 banned /56s and 6 banned /64s in this /48 folded into one ban \(last - control bytes}, folded.note)
      assert_equal %w[2001:db8:1:aa00::/64 2001:db8:2:1::/64 2001:db8:1::/48], cidrs
      assert_equal [ "by hand", "manual" ], [ manual.reload.note, manual.source ], "a manual ban is left exactly as written"
      assert_nil probe_ban("2001:db8:1:ffff::1"), "the rest of the /48 is covered: no further rows"
    end
  end

  test "bans spread thinly over many /56s of one /48 fold into the /48" do
    folding(threshold: 8, spread: 4) do
      seed_bans((1..7).map { |i| "2001:db8:1:#{(i * 0x100).to_s(16)}::/64" })

      folded = probe_ban("2001:db8:1:800::7")

      assert_equal "2001:db8:1::/48", folded.cidr
      assert_match(%r{\Aauto: 8 banned /64s in this /48 folded}, folded.note)
      assert_equal [ "2001:db8:1::/48" ], cidrs
    end
  end

  # The /64s of a /48 share no fixed string prefix once zero groups are
  # compressed; membership has to be decided on the addresses.
  test "folding counts by address, whatever the compressed spelling" do
    folding(threshold: 3, spread: 3) do
      probe_ban("2001:db8:1:5::1")   # shares the "2001:db8:" spelling, different /48
      probe_ban("2001:db8:0:0:1::")  # stored as 2001:db8::/64
      probe_ban("2001:db8:0:5::1")
      assert_equal 3, MailOnRails::BannedIp.count, "two in 2001:db8:0::/48, one next door"

      folded = probe_ban("2001:db8:0:ffff::1")

      assert_equal "2001:db8:0:ff00::/56", folded.cidr
      assert_equal %w[2001:db8:1:5::/64 2001:db8::/56 2001:db8:0:ff00::/56], cidrs
    end
  end

  test "nothing is folded over an allowlisted network, and ipv4 bans are never widened" do
    ENV["MAIL_ON_RAILS_HONEYPOT_ALLOWLIST"] = "2001:db8:1:99::/64"
    folding(threshold: 2, spread: 2) do
      3.times { |i| probe_ban("2001:db8:1:#{i + 1}::7") }
      3.times { |i| probe_ban("203.0.113.#{i + 1}") }

      assert_equal 6, MailOnRails::BannedIp.count
      assert_empty cidrs.grep(%r{/48|/56|/24})
    end
  ensure
    ENV.delete("MAIL_ON_RAILS_HONEYPOT_ALLOWLIST")
  end

  test "no fold takes in a login_allowed_networks entry or a source that did mail work lately" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "2001:db8:1:177::/64"
    store.record_closed_connection(protocol: "smtp", ip: "2001:db8:1:2aa::25", port: 25, messages: 1,
                                   connected_at: 1.hour.ago, closed_at: 1.hour.ago, duration_seconds: 1)
    folding(threshold: 6, spread: 3) do
      seed_bans(%w[2001:db8:1:100::/64 2001:db8:1:101::/64 2001:db8:1:200::/64 2001:db8:1:201::/64 2001:db8:1:300::/64])

      folded = probe_ban("2001:db8:1:301::7")

      assert_equal "2001:db8:1:300::/56", folded.cidr, "a /56 with nothing to protect is folded"
      assert_equal %w[2001:db8:1:100::/64 2001:db8:1:101::/64 2001:db8:1:200::/64 2001:db8:1:201::/64 2001:db8:1:300::/56], cidrs
      assert_nil MailOnRails::BannedIp.covering("2001:db8:1:177::5"), "the allowed network's /56 was left as /64s"
      assert_nil MailOnRails::BannedIp.covering("2001:db8:1:2aa::25"), "and so was the sending MX's"

      seed_bans(%w[2001:db8:1:400::/64 2001:db8:1:500::/64 2001:db8:1:600::/64])
      probe_ban("2001:db8:1:700::7")
      assert_empty cidrs.grep(%r{/48}), "eight /64s over seven /56s would be the /48's turn, but it holds both"
    end
  ensure
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")
  end

  # -- L5 (22 Dec): the ceiling ---------------------------------------------

  test "past the ceiling the oldest automatic rows make room; manual and DROP rows never do" do
    manual = MailOnRails::BannedIp.create!(cidr: "192.0.2.1", source: "manual", created_at: 3.years.ago)
    drop = MailOnRails::BannedIp.create!(cidr: "192.0.2.128/25", source: "spamhaus_drop", created_at: 3.years.ago)
    stubbed(MailOnRails::BannedIp, :automatic_rows_max, -> { 3 }) do
      3.times do |i|
        probe_ban("203.0.113.#{i + 1}")
        MailOnRails::BannedIp.where(cidr: "203.0.113.#{i + 1}").update_all(created_at: (10 - i).days.ago)
      end
      assert_equal 5, MailOnRails::BannedIp.count
      assert MailOnRails::BannedIp.automatic_cap_reached?

      newest = probe_ban("203.0.113.50")

      assert_equal "203.0.113.50", newest.cidr
      assert_equal %w[203.0.113.2 203.0.113.3 203.0.113.50], cidrs(MailOnRails::BannedIp.automatic)
      assert manual.reload
      assert drop.reload
    end
    assert_not MailOnRails::BannedIp.automatic_cap_reached?
  end

  test "a folded prefix is the last thing dropped: single addresses go first, however much younger" do
    seed_bans([ "2001:db8:aaaa::/48" ], at: 2.years.ago)
    seed_bans([ "2001:db8:bbbb:100::/56" ], at: 1.year.ago)
    seed_bans([ "192.0.2.66" ], at: 30.days.ago)
    stubbed(MailOnRails::BannedIp, :automatic_rows_max, -> { 3 }) do
      probe_ban("203.0.113.1")
      assert_equal %w[2001:db8:aaaa::/48 2001:db8:bbbb:100::/56 203.0.113.1], cidrs(MailOnRails::BannedIp.automatic)

      MailOnRails::BannedIp.where(cidr: "203.0.113.1").update_all(created_at: 4.days.ago)
      probe_ban("203.0.113.2")
      assert_equal %w[2001:db8:aaaa::/48 2001:db8:bbbb:100::/56 203.0.113.2], cidrs(MailOnRails::BannedIp.automatic)

      probe_ban("203.0.113.3")
      assert_equal %w[2001:db8:bbbb:100::/56 203.0.113.2 203.0.113.3], cidrs(MailOnRails::BannedIp.automatic),
                   "with no single address old enough, the oldest folded row goes"
    end
  end

  test "no ban younger than three days is dropped: a full list of fresh rows skips the new ban and says so once" do
    seed_bans(%w[203.0.113.1 203.0.113.2], at: 2.days.ago)
    seed_bans(%w[203.0.113.3], at: 1.hour.ago)
    stubbed(MailOnRails::BannedIp, :automatic_rows_max, -> { 3 }) do
      MailOnRails::BannedIp.instance_variable_set(:@cap_logged_at, nil)
      io = StringIO.new
      original = MailOnRails.logger
      MailOnRails.logger = ActiveSupport::Logger.new(io)
      begin
        assert_nil probe_ban("198.51.100.1")
        assert_nil probe_ban("198.51.100.2")
      ensure
        MailOnRails.logger = original
      end

      assert_equal %w[203.0.113.1 203.0.113.2 203.0.113.3], cidrs(MailOnRails::BannedIp.automatic), "nothing was flushed"
      assert_nil MailOnRails::BannedIp.covering("198.51.100.1")
      assert_equal 1, io.string.lines.grep(/automatic bans are at their ceiling/).size, "one line an hour, not one per ban"
    end
  ensure
    MailOnRails::BannedIp.instance_variable_set(:@cap_logged_at, nil)
  end
end
