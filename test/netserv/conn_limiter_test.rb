# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/netserv/conn_limiter"

class ConnLimiterTest < Minitest::Test
  Limiter = MailOnRails::Netserv::ConnLimiter

  test "process-wide cap acquires and releases" do
    limiter = Limiter.new(2)

    assert limiter.acquire
    assert limiter.acquire
    refute limiter.acquire
    limiter.release
    assert limiter.acquire
  end

  test "per-ip cap refuses one ip while others still connect" do
    limiter = Limiter.new(10, per_ip: 2)

    assert limiter.acquire("192.0.2.1")
    assert limiter.acquire("192.0.2.1")
    refute limiter.acquire("192.0.2.1"), "third connection from the same IP must be refused"
    assert limiter.acquire("192.0.2.2"), "other IPs must be unaffected"
  end

  test "release frees the per-ip slot" do
    limiter = Limiter.new(10, per_ip: 1)

    assert limiter.acquire("192.0.2.1")
    refute limiter.acquire("192.0.2.1")
    limiter.release("192.0.2.1")
    assert limiter.acquire("192.0.2.1")
  end

  test "nil ip counts only against the process-wide cap" do
    limiter = Limiter.new(2, per_ip: 1)

    assert limiter.acquire(nil)
    assert limiter.acquire(nil)
    refute limiter.acquire(nil), "the global cap must still bind"
  end

  test "per_ip nil or zero disables the per-ip cap" do
    [ nil, 0 ].each do |setting|
      limiter = Limiter.new(10, per_ip: setting)
      5.times { assert limiter.acquire("192.0.2.1") }
    end
  end

  test "ipv6 peers in one /64 share a per-ip budget; other /64s do not" do
    limiter = Limiter.new(10, per_ip: 2)

    assert limiter.acquire("2001:db8:1:2::1")
    assert limiter.acquire("2001:db8:1:2::2")
    refute limiter.acquire("2001:db8:1:2:dead:beef::3"), "a third address inside the same /64 must be refused"
    assert limiter.acquire("2001:db8:1:3::1"), "a neighbouring /64 is its own budget"
    assert limiter.acquire("2001:db8:1:2::1") == false

    limiter.release("2001:db8:1:2::2") # releasing any member frees the /64's slot
    assert limiter.acquire("2001:db8:1:2::9")
  end

  test "v4-mapped and plain ipv4 spellings share a budget" do
    limiter = Limiter.new(10, per_ip: 1)

    assert limiter.acquire("192.0.2.1")
    refute limiter.acquire("::ffff:192.0.2.1")
    limiter.release("::ffff:192.0.2.1")
    assert limiter.acquire("192.0.2.1")
    assert_equal 1, limiter.instance_variable_get(:@per_ip).size
  end

  test "the per-ip table does not accumulate released peers" do
    limiter = Limiter.new(200, per_ip: 2)
    100.times do |i|
      ip = "10.0.0.#{i}"
      limiter.acquire(ip)
      limiter.release(ip)
    end

    assert_empty limiter.instance_variable_get(:@per_ip)
  end

  # -- M6 (22 Dec): a share of the cap is kept for sources with standing --

  def split_limiter(max: 10, per_ip: 4, reserve: 2, per_unknown_ip: 1, standings: {})
    Limiter.new(max, per_ip: per_ip, reserve: reserve, per_unknown_ip: per_unknown_ip,
                standing: ->(ip) { standings[ip] })
  end

  test "strangers fill only the slots that are not kept, and a trusted source still gets in" do
    limiter = split_limiter(standings: { "198.51.100.7" => :trusted })

    8.times { |i| assert limiter.acquire("203.0.113.#{i + 1}"), "stranger #{i + 1} of 8 fits" }
    refute limiter.acquire("203.0.113.99"), "the ninth stranger meets the kept share"
    2.times { assert limiter.acquire("198.51.100.7"), "the kept slots are the trusted source's" }
    refute limiter.acquire("198.51.100.7"), "and the process-wide cap still binds"
  end

  test "a stranger is held to the lower per-address cap, a known or trusted source to the ordinary one" do
    limiter = split_limiter(max: 20, reserve: 0, per_unknown_ip: 2,
                            standings: { "198.51.100.7" => :trusted, "192.0.2.25" => :known })

    2.times { assert limiter.acquire("203.0.113.1") }
    refute limiter.acquire("203.0.113.1"), "a third connection from a stranger's address"
    4.times { assert limiter.acquire("192.0.2.25") }
    refute limiter.acquire("192.0.2.25")
    4.times { assert limiter.acquire("198.51.100.7") }
    refute limiter.acquire("198.51.100.7")
  end

  test "a source that only delivered mail shares the strangers' slots" do
    limiter = split_limiter(max: 6, per_ip: 4, reserve: 2, standings: { "192.0.2.25" => :known, "192.0.2.26" => :known })

    4.times { assert limiter.acquire("192.0.2.25") }
    refute limiter.acquire("192.0.2.26"), "delivering a message does not buy a kept slot"
    limiter.release("192.0.2.25")
    assert limiter.acquire("192.0.2.26")
  end

  test "the lower cap never raises a tighter per-ip cap" do
    limiter = split_limiter(per_ip: 1, per_unknown_ip: 3, reserve: 0)

    assert limiter.acquire("203.0.113.1")
    refute limiter.acquire("203.0.113.1")
  end

  test "releasing gives the shared slot back, whatever the source's standing has become" do
    standings = {}
    limiter = split_limiter(max: 4, reserve: 2, per_unknown_ip: 2, standings: standings)

    2.times { assert limiter.acquire("203.0.113.1") }
    refute limiter.acquire("203.0.113.2"), "both shared slots are taken"
    standings["203.0.113.1"] = :trusted # it logged in meanwhile
    limiter.release("203.0.113.1")
    assert limiter.acquire("203.0.113.2"), "its release freed a shared slot"
    limiter.release("203.0.113.1")
    limiter.release("203.0.113.2")

    assert_equal 0, limiter.instance_variable_get(:@shared_count)
    assert_empty limiter.instance_variable_get(:@shared)
    assert_equal 0, limiter.instance_variable_get(:@count)
  end

  test "a peer without an address counts with the strangers, without a per-address cap" do
    limiter = split_limiter(max: 5, reserve: 2)

    3.times { assert limiter.acquire(nil) }
    refute limiter.acquire(nil)
    limiter.release(nil)
    assert limiter.acquire(nil)
  end

  test "a share that would leave strangers nothing still leaves them one slot" do
    limiter = split_limiter(max: 2, reserve: 5)

    assert limiter.acquire("203.0.113.1")
    refute limiter.acquire("203.0.113.2")
  end

  test "the limits are resolved per check" do
    reserve = 0
    limiter = Limiter.new(4, per_ip: 4, reserve: -> { reserve }, per_unknown_ip: -> { 4 }, standing: ->(_ip) { })

    3.times { assert limiter.acquire("203.0.113.1") }
    reserve = 2
    refute limiter.acquire("203.0.113.1"), "a share switched on live applies to the next accept"
  end

  test "without a standing source the two plain caps are all there is" do
    limiter = Limiter.new(3, per_ip: 3, reserve: 2, per_unknown_ip: 1)

    3.times { assert limiter.acquire("203.0.113.1") }
  end
end
