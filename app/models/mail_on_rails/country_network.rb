# The address ranges registered to the countries named in the
# login_allowed_countries setting, one CIDR per row. The store reads them
# (Store::Base#login_allowed_cidrs, into Netserv::LoginAllowlist) to
# decide whose SMTP and IMAP logins fail whatever the password.
#
# The source is the Number Resource Organization's combined "delegated
# statistics" file: every block the five regional registries have handed
# out, each with the country it was registered to. It is public, needs no
# account or key, and is rebuilt daily. Registered country is not
# geolocation - a provider can register a block in one country and use it
# in another - which is why the setting has login_allowed_networks beside
# it. Only the countries the setting names are kept: a few thousand rows
# each, against ~650,000 in the file.
#
# CountryNetworksRefreshJob runs the import weekly and whenever the
# setting changes.
module MailOnRails
  class CountryNetwork < Record
    class FetchError < StandardError; end

    SOURCE = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"

    HTTP_TIMEOUT = 30
    # The file is ~60 MB today and grows with IPv6 deployment; it is
    # streamed line by line and never held, so the cap only bounds how
    # long a misbehaving endpoint can keep the job reading.
    MAX_BODY_BYTES = 512 * 1024 * 1024
    # Address records a believable copy of the file holds (the real one
    # has over 600,000). A truncated or wrong download must not shrink
    # the ranges of a country to whatever happened to arrive.
    MIN_RECORDS = 100_000
    # Registry statuses that mean "in use by someone in that country".
    STATUSES = %w[assigned allocated].freeze
    INSERT_BATCH = 1_000

    # (injectable for tests) Yields the source one line at a time.
    DEFAULT_FETCH = ->(url, &line) { each_line(url, &line) }

    class << self
      # The setting, as the upper-case codes rows are stored under.
      def wanted_countries
        MailOnRails::Settings[:login_allowed_countries].map(&:upcase).uniq.sort
      end

      # Replaces the table with the current ranges of +countries+ and
      # returns how many rows it now holds. Rows of countries no longer
      # wanted go; an empty list empties the table without a download.
      # Raises (leaving the table alone) on a failed or implausible fetch.
      def refresh!(countries: wanted_countries, fetch: DEFAULT_FETCH)
        if countries.empty?
          delete_all
          return 0
        end

        fresh = download(countries, fetch)
        (countries - fresh.map(&:first).uniq).each do |code|
          Rails.logger.warn("[mail_on_rails] login_allowed_countries: no address ranges are registered to #{code}")
        end
        replace_with(fresh)
        fresh.size
      end

      # { "CA" => 7599, ... } and the last successful import, for the
      # settings page.
      def counts = group(:country).count
      def refreshed_at = maximum(:updated_at)

      # Streams +url+, yielding each line without its newline. Timeouts
      # on every read and a byte cap on the whole body, like
      # SpamhausDrop.fetch_capped - but the body is never buffered.
      def each_line(url, limit: MAX_BODY_BYTES)
        uri = URI(url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = HTTP_TIMEOUT
        http.read_timeout = HTTP_TIMEOUT
        http.max_retries = 0
        read = 0
        buffer = +""
        http.request_get(uri.request_uri) do |response|
          unless response.is_a?(Net::HTTPSuccess)
            raise FetchError, "country ranges fetch failed: #{url} returned #{response.code}"
          end

          response.read_body do |chunk|
            read += chunk.bytesize
            raise FetchError, "country ranges body from #{url} exceeded #{limit} bytes" if read > limit

            buffer << chunk
            while (newline = buffer.index("\n"))
              yield buffer.slice!(0, newline + 1).chomp
            end
          end
        end
        yield buffer.chomp unless buffer.empty?
      rescue Timeout::Error, IOError, SystemCallError, SocketError, OpenSSL::SSL::SSLError, Net::ProtocolError => e
        raise FetchError, "country ranges fetch failed: #{url} (#{e.class}: #{e.message})"
      end

      # One record of the file as [ country, bits, first, last ] (the
      # range as integers), or nil for anything that is not an address
      # block in use: the header and summary lines, AS numbers, free and
      # reserved space, a garbled field.
      #
      #   arin|CA|ipv4|198.18.0.0|131072|19960618|assigned|...   start + address count
      #   arin|CA|ipv6|2001:db8::|32|20000327|assigned|...       start + prefix length
      def parse_line(line)
        _registry, country, type, start, value, _date, status = line.split("|", 8)
        return nil unless STATUSES.include?(status) && country&.match?(/\A[A-Z]{2}\z/)

        case type
        when "ipv4"
          addr = IPAddr.new(start)
          count = Integer(value, 10)
          return nil unless addr.ipv4? && count.positive? && addr.to_i + count <= 1 << 32

          [ country, 32, addr.to_i, addr.to_i + count - 1 ]
        when "ipv6"
          addr = IPAddr.new(start)
          prefix = Integer(value, 10)
          return nil unless addr.ipv6? && prefix.between?(1, 128)

          first = addr.mask(prefix).to_i
          [ country, 128, first, first + (1 << (128 - prefix)) - 1 ]
        end
      rescue IPAddr::Error, ArgumentError, TypeError
        nil
      end

      # Integer ranges => the fewest CIDR strings covering exactly them:
      # touching and overlapping ranges are merged first (a provider's
      # space is often registered in consecutive pieces), then each run is
      # cut into aligned blocks (an IPv4 record's address count need not
      # be a power of two).
      def cidrs_for(ranges, bits)
        merged = []
        ranges.sort.each do |first, last|
          if merged.any? && first <= merged.last[1] + 1
            merged.last[1] = last if last > merged.last[1]
          else
            merged << [ first, last ]
          end
        end
        family = bits == 32 ? Socket::AF_INET : Socket::AF_INET6
        merged.flat_map do |first, last|
          blocks = []
          while first <= last
            # The largest block that both starts on its own boundary at
            # +first+ and fits in what is left.
            aligned = first.zero? ? bits : (first & -first).bit_length - 1
            size = [ aligned, (last - first + 1).bit_length - 1 ].min
            blocks << "#{IPAddr.new(first, family)}/#{bits - size}"
            first += 1 << size
          end
          blocks
        end
      end

      private

      # [ [ country, cidr ], ... ] for +countries+ from one pass over the
      # source.
      def download(countries, fetch)
        ranges = Hash.new { |hash, key| hash[key] = [] }
        records = 0
        fetch.call(SOURCE) do |line|
          next unless line.include?("|ipv")

          country, bits, first, last = parse_line(line)
          next if country.nil?

          records += 1
          ranges[[ country, bits ]] << [ first, last ] if countries.include?(country)
        end
        if records < MIN_RECORDS
          raise FetchError, "country ranges from #{SOURCE} held only #{records} address records, " \
                            "keeping the existing rows"
        end

        ranges.sort.flat_map { |(country, bits), list| cidrs_for(list, bits).map { |cidr| [ country, cidr ] } }
      end

      # Rows that are still right stay (their ids with them); every row
      # gets the import's timestamp, which is both "refreshed X ago" and
      # what tells the stores' poll the list was looked at again.
      def replace_with(fresh)
        now = Time.current
        transaction do
          existing = pluck(:id, :country, :cidr)
          keep = fresh.to_set
          stale = existing.reject { |_id, country, cidr| keep.include?([ country, cidr ]) }.map(&:first)
          stale.each_slice(INSERT_BATCH) { |ids| where(id: ids).delete_all }
          have = existing.to_set { |_id, country, cidr| [ country, cidr ] }
          fresh.reject { |pair| have.include?(pair) }.each_slice(INSERT_BATCH) do |batch|
            insert_all(batch.map { |country, cidr| { country: country, cidr: cidr, created_at: now, updated_at: now } })
          end
          update_all(updated_at: now)
        end
      end
    end
  end
end
