# frozen_string_literal: true

require_relative "test_helper"
require "socket"
require "stringio"

class SpamhausDropTest < DbSuite::TestCase
  def fetch_returning(v4_cidrs)
    lambda do |url|
      if url.include?("v4")
        v4_cidrs.map { |cidr| %({"cidr":"#{cidr}"}) }.push(%({"type":"metadata"})).join("\n")
      else
        %({"cidr":"2001:db8::/32"})
      end
    end
  end

  test "imports the DROP list and a manual row keeps its note across refreshes" do
    MailOnRails::BannedIp.create!(cidr: "198.51.100.0/24", note: "manual ban", source: "manual")

    count = MailOnRails::SpamhausDrop.refresh!(fetch: fetch_returning([ "192.0.2.0/24", "198.51.100.0/24" ]))

    assert_equal 3, count
    manual = MailOnRails::BannedIp.find_by!(cidr: "198.51.100.0/24")
    assert_equal "manual", manual.source
    assert_equal "manual ban", manual.note
    assert_equal 2, MailOnRails::BannedIp.where(source: "spamhaus_drop").count

    # A later list without 192.0.2.0/24 drops that import; the manual row
    # is never spamhaus's to remove.
    MailOnRails::SpamhausDrop.refresh!(fetch: fetch_returning([ "203.0.113.0/24" ]))
    remaining = MailOnRails::BannedIp.order(:cidr).pluck(:cidr, :source)
    assert_includes remaining, [ "198.51.100.0/24", "manual" ]
    assert_includes remaining, [ "203.0.113.0/24", "spamhaus_drop" ]
    assert_not MailOnRails::BannedIp.exists?(cidr: "192.0.2.0/24")
  end

  # L6 (22 Dec): the file is not believed for breadth, for local space,
  # or over a network the operator named. DROP rows are enforced by every
  # listener and the web sign-in and no page removes them.
  test "entries broader than a DROP entry can be are left out, the rest is imported" do
    v6 = [ "::/0", "2000::/3", "2001:db8::/18", "2001:db8::/19" ]
    fetch = lambda do |url|
      (url.include?("v4") ? [ "0.0.0.0/0", "8.0.0.0/7", "192.0.2.0/24", "11.0.0.0/8" ] : v6)
        .map { |cidr| %({"cidr":"#{cidr}"}) }.join("\n")
    end

    assert_equal 3, MailOnRails::SpamhausDrop.refresh!(fetch: fetch)

    assert_equal %w[11.0.0.0/8 192.0.2.0/24 2001::/19], MailOnRails::BannedIp.spamhaus_drop.order(:cidr).pluck(:cidr)
    assert_nil MailOnRails::BannedIp.covering("8.8.8.8")
    assert_nil MailOnRails::BannedIp.covering("2607:f8b0::1")
  end

  test "entries that take in local space or a network the operator named are left out, and logged" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "198.51.100.10, 2001:db8:77::/48"
    ENV["MAIL_ON_RAILS_HONEYPOT_ALLOWLIST"] = "203.0.113.0/24"
    v4 = [ "10.0.0.0/8", "172.16.5.0/24", "100.64.0.0/16", "198.51.100.0/24", "203.0.113.128/25", "192.0.2.0/24" ]
    fetch = lambda do |url|
      (url.include?("v4") ? v4 : [ "fd00::/8", "2001:db8::/32", "2001:db9::/32" ]).map { |cidr| %({"cidr":"#{cidr}"}) }.join("\n")
    end
    io = StringIO.new
    original = MailOnRails.logger
    MailOnRails.logger = ActiveSupport::Logger.new(io)

    count = begin
      MailOnRails::SpamhausDrop.refresh!(fetch: fetch)
    ensure
      MailOnRails.logger = original
    end

    assert_equal 2, count
    assert_equal %w[192.0.2.0/24 2001:db9::/32], MailOnRails::BannedIp.spamhaus_drop.order(:cidr).pluck(:cidr)
    assert_nil MailOnRails::BannedIp.covering("198.51.100.10"), "the owner's app server is not banned by an import"
    assert_nil MailOnRails::BannedIp.covering("10.20.0.1")
    assert_equal 7, io.string.lines.grep(/DROP entry .* not imported/).size
    assert_match(%r{DROP entry 198\.51\.100\.0/24 .* overlaps 198\.51\.100\.10/32}, io.string)
  ensure
    ENV.delete("MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS")
    ENV.delete("MAIL_ON_RAILS_HONEYPOT_ALLOWLIST")
  end

  test "a file with nothing believable in it keeps the existing rows" do
    MailOnRails::SpamhausDrop.refresh!(fetch: fetch_returning([ "192.0.2.0/24" ]))

    assert_raises(RuntimeError) do
      MailOnRails::SpamhausDrop.refresh!(fetch: ->(_url) { %({"cidr":"0.0.0.0/0"}\n{"cidr":"10.0.0.0/8"}) })
    end
    assert MailOnRails::BannedIp.exists?(cidr: "192.0.2.0/24")
    assert_not MailOnRails::BannedIp.exists?(cidr: "0.0.0.0/0")
  end

  # Serves one HTTP response with the given body over a background thread,
  # yielding "http://127.0.0.1:<port>/". Chunked so the reader sees bytes
  # before the whole body is (never) finished.
  def with_http_server(body_bytes)
    server = TCPServer.new("127.0.0.1", 0)
    thread = Thread.new do
      socket = server.accept
      socket.gets("\r\n\r\n") # drain the request headers
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: #{body_bytes.bytesize}\r\n\r\n")
      socket.write(body_bytes)
      socket.close
    rescue IOError, Errno::EPIPE
      nil # the client hung up when the cap tripped - expected
    end
    yield "http://127.0.0.1:#{server.addr[1]}/drop_v4.json"
  ensure
    thread&.kill
    server&.close
  end

  test "the capped fetch aborts a body past the byte limit" do
    with_http_server("x" * 2048) do |url|
      error = assert_raises(MailOnRails::SpamhausDrop::FetchError) do
        MailOnRails::SpamhausDrop.fetch_capped(url, limit: 1024)
      end
      assert_match(/exceeded 1024 bytes/, error.message)
    end
  end

  test "the capped fetch returns a body within the limit" do
    with_http_server(%({"cidr":"192.0.2.0/24"})) do |url|
      assert_equal %({"cidr":"192.0.2.0/24"}), MailOnRails::SpamhausDrop.fetch_capped(url, limit: 1024)
    end
  end

  test "the capped fetch raises on a non-success status" do
    server = TCPServer.new("127.0.0.1", 0)
    thread = Thread.new do
      socket = server.accept
      socket.gets("\r\n\r\n")
      socket.write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
      socket.close
    rescue IOError, Errno::EPIPE
      nil
    end
    url = "http://127.0.0.1:#{server.addr[1]}/drop_v4.json"

    error = assert_raises(MailOnRails::SpamhausDrop::FetchError) { MailOnRails::SpamhausDrop.fetch_capped(url) }
    assert_match(/returned 503/, error.message)
  ensure
    thread&.kill
    server&.close
  end
end
