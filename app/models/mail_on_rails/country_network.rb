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
    # The share of a country's rows one import may take away. Blocks do
    # move between countries, a handful a week; an import that drops a
    # tenth of a country (or all of it) is a file that is cut short, in
    # another format, or not the file - and believing it turns the
    # owner's next login from home into a failed one, and with
    # auth_auto_ban into a permanent ban. refresh!(force: true) is for
    # the day the registries really did that.
    MAX_SHRINK = 0.10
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
      # Raises FetchError, leaving the table alone, on a failed fetch and
      # on a file that cannot be believed: one that holds fewer records
      # than its own summary lines announce, one that knows none of the
      # wanted codes, and one after which a country that has rows would
      # have none or have lost more than MAX_SHRINK of them (+force+
      # skips that last check, for an operator who has looked).
      #
      # A wanted code the file does not use at all ("UK" - the registries
      # say GB) is an error in the log and imports nothing for that code;
      # the others are imported.
      def refresh!(countries: wanted_countries, fetch: DEFAULT_FETCH, force: false)
        if countries.empty?
          delete_all
          return 0
        end

        fresh, known_codes = download(countries, fetch)
        unknown = countries - known_codes
        unknown.each do |code|
          MailOnRails.logger.error("[mail_on_rails] login_allowed_countries: #{code} is not a country code the registries " \
                                   "use (they follow ISO 3166: GB, not UK) - no address is allowed by it")
        end
        if unknown.size == countries.size
          raise FetchError, "country ranges from #{SOURCE} know none of #{countries.join(", ")}, keeping the existing rows"
        end
        refuse_shrink(fresh, countries) unless force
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

      # [ [ [ country, cidr ], ... ] for +countries+, every country code
      # the file uses ] from one pass over the source.
      #
      # The file says how long it is: one summary line per record type,
      #   nro|*|ipv4|*|271885|summary
      # giving the number of record lines of that type. Both address
      # types must be announced and no fewer lines than announced may
      # have arrived, so a file cut short anywhere - above MIN_RECORDS
      # too - is refused. (More lines than announced are let through: the
      # check is for a missing tail, and must not start failing over a
      # counting convention.)
      def download(countries, fetch)
        ranges = Hash.new { |hash, key| hash[key] = [] }
        records = 0
        announced = {}
        lines = Hash.new(0)
        codes = Set.new
        fetch.call(SOURCE) do |line|
          next unless line.include?("|ipv")

          _registry, code, type, _start, value, tail = line.split("|", 7)
          if code == "*"
            announced[type] = Integer(value, 10, exception: false) if tail == "summary"
            next
          end
          lines[type] += 1
          country, bits, first, last = parse_line(line)
          next if country.nil?

          records += 1
          codes << country
          ranges[[ country, bits ]] << [ first, last ] if countries.include?(country)
        end
        if records < MIN_RECORDS
          raise FetchError, "country ranges from #{SOURCE} held only #{records} address records, " \
                            "keeping the existing rows"
        end
        %w[ipv4 ipv6].each do |type|
          next if announced[type] && lines[type] >= announced[type]

          raise FetchError, "country ranges from #{SOURCE} are incomplete: #{lines[type]} #{type} records where " \
                            "the file announces #{announced[type] || "none (no summary line)"}, keeping the existing rows"
        end

        [ ranges.sort.flat_map { |(country, bits), list| cidrs_for(list, bits).map { |cidr| [ country, cidr ] } },
          codes.to_a ]
      end

      # Raises when +fresh+ would leave a country that has rows with none,
      # or with more than MAX_SHRINK of them gone (see there).
      def refuse_shrink(fresh, countries)
        incoming = fresh.map(&:first).tally
        counts.slice(*countries).each do |country, have|
          now = incoming.fetch(country, 0)
          next if now >= have * (1 - MAX_SHRINK)

          raise FetchError, "country ranges from #{SOURCE} would cut #{country} from #{have} rows to #{now}, " \
                            "keeping the existing rows (CountryNetwork.refresh!(force: true) imports it anyway)"
        end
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
