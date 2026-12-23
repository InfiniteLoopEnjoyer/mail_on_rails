# Imports the Spamhaus DROP list ("Don't Route Or Peer": hijacked and
# criminal-controlled netblocks, free to download and redistribute) into
# BannedIp, so those ranges ride the same enforcement path as manual bans
# - the accept-side denylist the SMTP and IMAP listeners poll, plus the
# web login check. The list is small (hundreds of CIDRs) and changes
# slowly; SpamhausDropRefreshJob runs this daily.
#
# DROP is deliberately narrow - it will not list a random botnet member
# brute-forcing IMAP; those still get banned by hand from the auth
# attempts page.
require "mail_on_rails/netserv/ip"

module MailOnRails
  class SpamhausDrop
    class FetchError < StandardError; end

    SOURCES = %w[
      https://www.spamhaus.org/drop/drop_v4.json
      https://www.spamhaus.org/drop/drop_v6.json
    ].freeze

    HTTP_TIMEOUT = 20
    # DROP v4+v6 are hundreds of KB today; 10 MB is generous headroom
    # without letting a hostile or misbehaving endpoint stream unbounded
    # bytes into the refresh job's memory.
    MAX_BODY_BYTES = 10 * 1024 * 1024

    # The broadest netblock believed from the file. DROP rows skip
    # BannedIp's own breadth floor (Spamhaus lists what it lists), every
    # listener and the web sign-in enforce them, and no page removes
    # them - so one line reading 0.0.0.0/0 would close the server to the
    # world until someone opened a console. A /8 is the largest block
    # the IPv4 registries ever handed out; a /19 is the largest IPv6
    # allocation to a single network operator. DROP's own entries are
    # far narrower than either.
    MIN_IPV4_PREFIX = 8
    MIN_IPV6_PREFIX = 19

    # (injectable for tests, DnsPublisher-style)
    DEFAULT_FETCH = ->(url) { fetch_capped(url) }

    # Streams the response with timeouts and a hard byte cap. Net::HTTP#get
    # buffers the whole body before any size check runs, so a slow or
    # oversized endpoint could exhaust the worker; reading in chunks lets
    # the cap abort mid-stream.
    def self.fetch_capped(url, limit: MAX_BODY_BYTES)
      uri = URI(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = HTTP_TIMEOUT
      http.read_timeout = HTTP_TIMEOUT
      http.max_retries = 0
      body = +""
      http.request_get(uri.request_uri) do |response|
        unless response.is_a?(Net::HTTPSuccess)
          raise FetchError, "Spamhaus DROP fetch failed: #{url} returned #{response.code}"
        end

        response.read_body do |chunk|
          body << chunk
          raise FetchError, "Spamhaus DROP body from #{url} exceeded #{limit} bytes" if body.bytesize > limit
        end
      end
      body
    rescue Timeout::Error, IOError, SystemCallError, SocketError, OpenSSL::SSL::SSLError, Net::ProtocolError => e
      raise FetchError, "Spamhaus DROP fetch failed: #{url} (#{e.class}: #{e.message})"
    end

    def self.refresh!(fetch: DEFAULT_FETCH)
      cidrs = SOURCES.flat_map { |url| parse(fetch.call(url), url) }.uniq

      # A refresh must never wipe the imported rows because of a bad fetch -
      # fetch raised on HTTP errors above, and an empty parse is treated the
      # same way (Spamhaus without a single listed netblock is not a
      # plausible state of the world).
      raise "Spamhaus DROP parsed to an empty list, keeping existing rows" if cidrs.empty?

      now = Time.current
      BannedIp.transaction do
        BannedIp.spamhaus_drop.where.not(cidr: cidrs).delete_all
        # insert_all skips rows whose cidr already exists (imported earlier,
        # or banned manually - the manual row wins and keeps its note).
        # MySQL rejects unique_by but its plain insert_all already skips
        # duplicate-key rows, so the conflict target goes only where it is
        # supported.
        BannedIp.insert_all(
          cidrs.map { |cidr| { cidr: cidr, source: "spamhaus_drop", created_at: now, updated_at: now } },
          **(BannedIp.connection.supports_insert_conflict_target? ? { unique_by: :cidr } : {})
        )
        # The auth attempts page reads "refreshed X ago" off updated_at.
        BannedIp.spamhaus_drop.update_all(updated_at: now)
      end
      # insert_all/delete_all skip callbacks, so poke any same-process
      # listeners explicitly, like BannedIp's after_commit would have.
      MailOnRails.refresh_denylists
      cidrs.size
    end

    # One DROP file: newline-delimited JSON, one {"cidr": ...} object per
    # listed netblock plus copyright/timestamp metadata lines without a
    # cidr key. Entries are canonicalized so they can never collide with a
    # differently-written manual row.
    #
    # The file is not believed for everything it says. An entry is left
    # out, with a line in the log, when it is broader than a DROP entry
    # can be (MIN_IPV4_PREFIX / MIN_IPV6_PREFIX), when it takes in local
    # address space (the listeners' own network), or when it overlaps a
    # network the operator named: login_allowed_networks and the
    # honeypot allowlist. The rest of the file is still imported.
    def self.parse(body, url)
      named = protected_networks
      body.each_line.filter_map do |line|
        cidr = JSON.parse(line)["cidr"] rescue nil
        next if cidr.blank?

        begin
          canonical = BannedIp.canonicalize(cidr)
        rescue IPAddr::Error
          Rails.logger.warn("[mail_on_rails] unparseable DROP entry #{cidr.inspect} from #{url}")
          next
        end
        if (why = refusal(IPAddr.new(canonical), named))
          MailOnRails.logger.warn("[mail_on_rails] DROP entry #{canonical} from #{url} not imported: #{why}")
          next
        end
        canonical
      end
    end

    # Why a DROP entry must not become a ban, or nil when it may.
    def self.refusal(net, named)
      min = net.ipv4? ? MIN_IPV4_PREFIX : MIN_IPV6_PREFIX
      return "broader than /#{min}" if net.prefix < min
      return "it takes in local address space" if Netserv::LOCAL.any? { |local| overlap?(local, net) }

      hit = named.find { |allowed| overlap?(allowed, net) }
      "it overlaps #{hit}/#{hit.prefix}, which login_allowed_networks or the honeypot allowlist names" if hit
    end

    def self.protected_networks
      listed = MailOnRails::Settings[:login_allowed_networks].filter_map do |cidr|
        IPAddr.new(cidr.to_s)
      rescue IPAddr::Error
        nil
      end
      listed + HoneypotEvent.allowlist_networks
    end

    def self.overlap?(a, b)
      a.ipv4? == b.ipv4? && (a.include?(b) || b.include?(a))
    end
  end
end
