# frozen_string_literal: true

require_relative "test_helper"
require "socket"
require "stringio"
require "mail_on_rails/netserv/login_allowlist"

# The login allowlist's data: importing the registries' country ranges
# (CountryNetwork), and the list the store builds from them and the
# login_allowed_countries / login_allowed_networks settings.
class CountryNetworkTest < DbSuite::TestCase
  ENV_KEYS = %w[MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS].freeze

  # The file's opening lines for +records+: the version line, one summary
  # line per record type giving how many lines of it follow, an AS record.
  def header(records, ipv4: records.count { |r| r.include?("|ipv4|") }, ipv6: records.count { |r| r.include?("|ipv6|") })
    [ "2|nro|20261205|#{records.size + 1}|19821213|20261205|+0000",
      ("nro|*|ipv4|*|#{ipv4}|summary" if ipv4),
      ("nro|*|ipv6|*|#{ipv6}|summary" if ipv6),
      "arin|CA|asn|577|1|19900101|assigned|x|e-stats" ].compact
  end

  # Every file needs both address types; tests that only care about IPv4
  # get one IPv6 record of a country nobody asks for.
  FILLER_V6 = "ripencc|DE|ipv6|2001:db8:ffff::|48|20000327|assigned|z"

  def setup
    super
    ENV_KEYS.each { |key| ENV.delete(key) }
    MailOnRails::Settings.reset!
    MailOnRails::Settings.store = -> { MailOnRails::Setting.override_rows }
    ActiveJob::Base.queue_adapter = :test
    ActiveJob::Base.queue_adapter.enqueued_jobs.clear
    @min_records = MailOnRails::CountryNetwork::MIN_RECORDS
    silence_warnings { MailOnRails::CountryNetwork.const_set(:MIN_RECORDS, 1) }
  end

  def teardown
    silence_warnings { MailOnRails::CountryNetwork.const_set(:MIN_RECORDS, @min_records) }
    ENV_KEYS.each { |key| ENV.delete(key) }
    MailOnRails::Settings.reset!
  end

  def store = @store ||= MailOnRails::Store::Base.new

  def fetch_returning(*records, **summary)
    records += [ FILLER_V6 ]
    ->(_url, &line) { (header(records, **summary) + records).each(&line) }
  end

  def refresh(countries, *records, force: false, **summary)
    MailOnRails::CountryNetwork.refresh!(countries: countries, fetch: fetch_returning(*records, **summary), force: force)
  end

  def captured_log
    io = StringIO.new
    original = MailOnRails.logger
    MailOnRails.logger = ActiveSupport::Logger.new(io)
    yield
    io.string
  ensure
    MailOnRails.logger = original
  end

  def cidrs(country) = MailOnRails::CountryNetwork.where(country: country).order(:cidr).pluck(:cidr)

  test "parse_line reads address blocks in use and nothing else" do
    parse = MailOnRails::CountryNetwork.method(:parse_line)

    assert_equal [ "CA", 32, IPAddr.new("198.18.0.0").to_i, IPAddr.new("198.19.255.255").to_i ],
                 parse.call("arin|CA|ipv4|198.18.0.0|131072|19960618|assigned|hash|e-stats")
    assert_equal [ "CA", 128, IPAddr.new("2001:db8::").to_i, IPAddr.new("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff").to_i ],
                 parse.call("arin|CA|ipv6|2001:db8::|32|20000327|allocated|hash")
    assert_nil parse.call("nro|*|ipv4|*|271885|summary")
    assert_nil parse.call("arin|US|asn|1|1|20010920|assigned|hash|e-stats")
    assert_nil parse.call("arin||ipv4|198.18.0.0|256||available||")
    assert_nil parse.call("iana|ZZ|ipv4|10.0.0.0|16777216|19950101|reserved|ietf|iana")
    assert_nil parse.call("arin|CA|ipv4|not-an-address|256|19960618|assigned|hash")
    assert_nil parse.call("arin|CA|ipv4|198.18.0.0|lots|19960618|assigned|hash")
    assert_nil parse.call("arin|CA|ipv4|255.255.255.0|512|19960618|assigned|hash"), "runs off the end of IPv4"
    assert_nil parse.call("arin|CA|ipv6|2001:db8::|129|20000327|assigned|hash")
    assert_nil parse.call("")
  end

  test "cidrs_for merges touching ranges and cuts odd-sized ones into aligned blocks" do
    to_i = ->(ip) { IPAddr.new(ip).to_i }
    cidrs_for = MailOnRails::CountryNetwork.method(:cidrs_for)

    # Two consecutive /24s registered separately are one /23.
    assert_equal [ "192.0.2.0/23" ],
                 cidrs_for.call([ [ to_i["192.0.3.0"], to_i["192.0.3.255"] ], [ to_i["192.0.2.0"], to_i["192.0.2.255"] ] ], 32)
    # 768 addresses from an odd boundary: a /24 then a /23.
    assert_equal [ "198.51.101.0/24", "198.51.102.0/23" ],
                 cidrs_for.call([ [ to_i["198.51.101.0"], to_i["198.51.103.255"] ] ], 32)
    # A range inside another adds nothing; a single address is a /32.
    assert_equal [ "203.0.113.0/24" ],
                 cidrs_for.call([ [ to_i["203.0.113.0"], to_i["203.0.113.255"] ], [ to_i["203.0.113.16"], to_i["203.0.113.31"] ] ], 32)
    assert_equal [ "203.0.113.7/32" ], cidrs_for.call([ [ to_i["203.0.113.7"], to_i["203.0.113.7"] ] ], 32)
    assert_equal [ "0.0.0.0/0" ], cidrs_for.call([ [ 0, (1 << 32) - 1 ] ], 32)
    assert_equal [ "2001:db8::/31" ],
                 cidrs_for.call([ [ to_i["2001:db8::"], to_i["2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"] ],
                                  [ to_i["2001:db9::"], to_i["2001:db9:ffff:ffff:ffff:ffff:ffff:ffff"] ] ], 128)
  end

  test "refresh imports only the wanted countries, v4 and v6" do
    count = refresh(%w[CA],
                    "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a",
                    "arin|CA|ipv4|192.0.3.0|256|19960618|assigned|b",
                    "arin|CA|ipv6|2001:db8::|32|20000327|assigned|c",
                    "arin|US|ipv4|198.51.100.0|256|19960618|assigned|d",
                    "arin|CA|ipv4|203.0.113.0|256|19960618|reserved|e")

    assert_equal 2, count
    assert_equal [ "192.0.2.0/23", "2001:db8::/32" ], cidrs("CA")
    assert_empty cidrs("US")
  end

  test "a later refresh drops ranges that moved away and countries no longer wanted" do
    refresh(%w[CA US],
            "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a",
            "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")
    kept = MailOnRails::CountryNetwork.find_by!(cidr: "192.0.2.0/24")

    refresh(%w[CA],
            "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a",
            "arin|CA|ipv4|203.0.113.0|256|19960618|assigned|c",
            "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")

    assert_equal [ "192.0.2.0/24", "203.0.113.0/24" ], cidrs("CA")
    assert_empty cidrs("US")
    assert_equal kept.id, MailOnRails::CountryNetwork.find_by!(cidr: "192.0.2.0/24").id, "an unchanged row is not rewritten"
  end

  test "an empty country list empties the table without a download" do
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")

    count = MailOnRails::CountryNetwork.refresh!(countries: [], fetch: ->(*) { flunk "must not fetch" })

    assert_equal 0, count
    assert_equal 0, MailOnRails::CountryNetwork.count
  end

  test "a truncated download keeps the existing rows" do
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")
    silence_warnings { MailOnRails::CountryNetwork.const_set(:MIN_RECORDS, 5) }

    assert_raises(MailOnRails::CountryNetwork::FetchError) do
      refresh(%w[CA], "arin|CA|ipv4|203.0.113.0|256|19960618|assigned|c")
    end
    assert_equal [ "192.0.2.0/24" ], cidrs("CA")
  end

  # -- L2 (22 Dec): a file that cannot be believed changes nothing -------

  CA_BLOCKS = Array.new(20) { |i| "arin|CA|ipv4|192.0.#{i * 2}.0|256|19960618|assigned|a#{i}" }.freeze

  test "a file with fewer records than its own summary announces is refused, above the record floor too" do
    refresh(%w[CA], *CA_BLOCKS)

    error = assert_raises(MailOnRails::CountryNetwork::FetchError) do
      refresh(%w[CA], *CA_BLOCKS.first(19), ipv4: 20)
    end
    assert_match(/incomplete: 19 ipv4 records where the file announces 20/, error.message)
    assert_equal 20, cidrs("CA").size

    assert_raises(MailOnRails::CountryNetwork::FetchError) { refresh(%w[CA], *CA_BLOCKS, ipv6: 5) }
    assert_equal 20, cidrs("CA").size
  end

  test "a file without its summary lines is refused" do
    error = assert_raises(MailOnRails::CountryNetwork::FetchError) { refresh(%w[CA], *CA_BLOCKS, ipv6: nil) }

    assert_match(/no summary line/, error.message)
    assert_equal 0, MailOnRails::CountryNetwork.count
  end

  test "an import that would drop a country to nothing keeps the table" do
    refresh(%w[CA], *CA_BLOCKS)

    error = assert_raises(MailOnRails::CountryNetwork::FetchError) do
      refresh(%w[CA], "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")
    end
    assert_match(/know none of CA/, error.message)
    assert_raises(MailOnRails::CountryNetwork::FetchError) do
      refresh(%w[CA US], "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")
    end
    assert_equal 20, cidrs("CA").size
    assert_empty cidrs("US")
  end

  test "an import that would take more than a tenth of a country's rows keeps the table" do
    refresh(%w[CA], *CA_BLOCKS)

    error = assert_raises(MailOnRails::CountryNetwork::FetchError) { refresh(%w[CA], *CA_BLOCKS.first(17)) }
    assert_match(/would cut CA from 20 rows to 17/, error.message)
    assert_equal 20, cidrs("CA").size

    assert_equal 18, refresh(%w[CA], *CA_BLOCKS.first(18)), "a tenth is within what a week moves"
    assert_equal 18, cidrs("CA").size
  end

  test "force imports a shrunken country, and a country no longer wanted goes without it" do
    refresh(%w[CA US], *CA_BLOCKS, "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")

    assert_equal 10, refresh(%w[CA], *CA_BLOCKS.first(10), force: true)
    assert_equal 10, cidrs("CA").size
    assert_empty cidrs("US"), "dropping a country from the setting is not a shrink"
  end

  test "a code the registries do not use is an error in the log, and the rest is imported" do
    log = captured_log do
      assert_equal 1, refresh(%w[CA UK], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a",
                              "ripencc|GB|ipv4|198.51.100.0|256|19960618|assigned|b")
    end

    assert_match(/UK is not a country code the registries use/, log)
    assert_equal [ "192.0.2.0/24" ], cidrs("CA")
    assert_empty cidrs("UK")
  end

  test "a failed fetch keeps the existing rows" do
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")

    assert_raises(MailOnRails::CountryNetwork::FetchError) do
      MailOnRails::CountryNetwork.refresh!(countries: %w[CA],
                                           fetch: ->(*) { raise MailOnRails::CountryNetwork::FetchError, "503" })
    end
    assert_equal [ "192.0.2.0/24" ], cidrs("CA")
  end

  # Serves one HTTP response over a background thread, yielding its URL.
  def with_http_server(body)
    server = TCPServer.new("127.0.0.1", 0)
    thread = Thread.new do
      socket = server.accept
      socket.gets("\r\n\r\n")
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n")
      body.each_char.each_slice(7) { |piece| socket.write(piece.join) } # lines straddle reads
      socket.close
    rescue IOError, Errno::EPIPE
      nil # the client hung up when the cap tripped - expected
    end
    yield "http://127.0.0.1:#{server.addr[1]}/nro-delegated-stats"
  ensure
    thread&.kill
    server&.close
  end

  test "each_line streams the body a line at a time, last line with or without a newline" do
    with_http_server("first|line\nsecond|line\nthird") do |url|
      lines = []
      MailOnRails::CountryNetwork.each_line(url) { |line| lines << line }

      assert_equal %w[first|line second|line third], lines
    end
  end

  test "each_line aborts a body past the byte limit" do
    with_http_server("x" * 4096) do |url|
      error = assert_raises(MailOnRails::CountryNetwork::FetchError) do
        MailOnRails::CountryNetwork.each_line(url, limit: 1024) { |_line| nil }
      end
      assert_match(/exceeded 1024 bytes/, error.message)
    end
  end

  # -- the list the store builds -------------------------------------

  test "with neither setting the store returns no restriction" do
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")

    assert_equal [], store.login_allowed_cidrs
  end

  test "the store returns the listed countries' ranges plus the extra networks" do
    refresh(%w[CA US],
            "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a",
            "arin|US|ipv4|198.51.100.0|256|19960618|assigned|b")
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "ca"
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "203.0.113.9, 2001:db8:5::/48"

    assert_equal [ "192.0.2.0/24", "2001:db8:5::/48", "203.0.113.9" ], store.login_allowed_cidrs.sort
  end

  test "countries without imported ranges restrict nothing on their own" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"

    assert_equal [], store.login_allowed_cidrs
  end

  test "countries without imported ranges do not switch the listed networks off" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "203.0.113.9"

    assert_equal [ "203.0.113.9" ], store.login_allowed_cidrs
  end

  test "networks on their own are the whole allowlist" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "203.0.113.9"

    assert_equal [ "203.0.113.9" ], store.login_allowed_cidrs
  end

  test "the stamp changes with either setting and with an import" do
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    before = store.login_allowed_cidrs_stamp
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")
    imported = store.login_allowed_cidrs_stamp
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS"] = "203.0.113.9"
    extra = store.login_allowed_cidrs_stamp

    assert_kind_of Array, before
    refute_equal before, imported
    refute_equal imported, extra
  end

  test "an allowlist enforces what the store returns" do
    refresh(%w[CA], "arin|CA|ipv4|192.0.2.0|256|19960618|assigned|a")
    ENV["MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES"] = "CA"
    list = MailOnRails::Netserv::LoginAllowlist.new(store, ttl: 0).tap(&:refresh!)

    assert_not list.refuses?("192.0.2.77")
    assert list.refuses?("198.51.100.1")
  end

  # -- the settings ---------------------------------------------------------

  test "the settings refuse junk" do
    assert_raises(ArgumentError) { MailOnRails::Setting.write(:login_allowed_countries, "Canada") }
    assert_raises(ArgumentError) { MailOnRails::Setting.write(:login_allowed_networks, "203.0.113.9, nonsense") }
    assert_equal %w[ca US], MailOnRails::Setting.write(:login_allowed_countries, "ca, US")
    assert_equal [ "203.0.113.0/24" ], MailOnRails::Setting.write(:login_allowed_networks, "203.0.113.0/24")
  end

  test "changing the country list enqueues an import; other settings do not" do
    jobs = lambda do
      ActiveJob::Base.queue_adapter.enqueued_jobs.count { |job| job["job_class"] == "MailOnRails::CountryNetworksRefreshJob" }
    end

    MailOnRails::Setting.write(:login_allowed_networks, "203.0.113.9")
    MailOnRails::Setting.write(:smtp_max_conn, "55")
    assert_equal 0, jobs.call

    MailOnRails::Setting.write(:login_allowed_countries, "CA")
    assert_equal 1, jobs.call

    MailOnRails::Setting.clear(:login_allowed_countries)
    assert_equal 2, jobs.call
  end
end
