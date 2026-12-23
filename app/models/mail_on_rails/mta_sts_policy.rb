require "net/http"
require "ipaddr"
require "timeout"
require "mail_on_rails/sender_auth/dns"
require "mail_on_rails/netserv/ip"

# A recipient domain's cached MTA-STS policy (RFC 8461) - the sending
# side of the protocol; MtaSts is our published side. The DB row is the
# cache RFC 8461 requires: once fetched, a policy stays in force for its
# max_age even if the _mta-sts TXT record or the policy host disappear,
# so a DNS-blocking attacker can't downgrade a domain we've seen before.
#
# Refreshes are driven by the TXT record's id: a new id (or an expired
# cache) triggers an HTTPS fetch of
# https://mta-sts.<domain>/.well-known/mta-sts.txt over verified WebPKI
# TLS, with no redirects. An unchanged id fetches nothing, so on its own
# that would let every policy lapse exactly max_age after it was first
# seen; RefreshMtaStsPoliciesJob re-fetches each cached policy on a
# schedule and extends it for as long as the domain keeps publishing it
# (RFC 8461 section 10.2).
module MailOnRails
  class MtaStsPolicy < Record
    class FetchError < StandardError; end
    # One address of the policy host could not be connected to at all;
    # fetch_policy_body moves on to the next address before giving up.
    class UnreachableError < FetchError; end
    # No verdict could be reached and guessing "no policy" would be the
    # downgrade: the caller defers the delivery (lookup).
    class Unresolved < StandardError; end

    serialize :mx_patterns, coder: JSON

    MODES = %w[enforce testing none].freeze
    MAX_POLICY_BYTES = 64 * 1024
    MAX_AGE_CAP = 31_557_600 # RFC 8461 section 3.2
    HTTP_TIMEOUT = 10
    # Bound on one request, connect to last byte. HTTP_TIMEOUT only limits
    # one silence: a policy host that sends a header line or a body byte
    # every few seconds held the delivery job for as long as it liked.
    # RFC 8461 section 3.3 suggests a timeout of the order of a minute; a
    # policy is a few hundred bytes, so half of that is ample.
    DEADLINE = 30
    # Addresses of the policy host tried before giving up. Each
    # unreachable one costs an open timeout, and how many the name
    # resolves to is up to whoever owns it.
    MAX_POLICY_ADDRESSES = 3

    # SSRF guard: mta-sts.<domain> is attacker-controlled DNS (anyone we
    # deliver to picks where it points), and the fetch runs on the delivery
    # worker's own network position - so a policy host must not resolve
    # into private, link-local, loopback, CGNAT, or otherwise non-routable
    # space. TLS verification already stops data exfiltration; this stops
    # the blind connect/port-probe primitive. The set itself lives in
    # Netserv (OutboundDeliverer vets MX targets against the same one).
    NON_ROUTABLE = Netserv::NON_ROUTABLE

    # What a delivery attempt gets: the policy in force (nil when none) and
    # whether the domain advertises a policy we could not obtain - which
    # TLS-RPT reports as sts-policy-fetch-error.
    Lookup = Struct.new(:policy, :fetch_error, keyword_init: true)
    NONE = Lookup.new(policy: nil, fetch_error: false)

    def self.lookup(domain, dns: MailOnRails::SenderAuth::Dns.shared)
      domain = domain.to_s.downcase
      cached = find_by(domain: domain)
      lapsed = cached if cached&.expired?
      cached = nil if lapsed

      begin
        txt_id = published_id(domain, dns)
      rescue MailOnRails::SenderAuth::Dns::TempError => e
        # Resolver trouble: whatever is validly cached stays in force.
        # With nothing valid left of a policy that demanded TLS, a lookup
        # that merely failed is no evidence the policy is gone - and
        # making this lookup time out at the moment of expiry is cheaper
        # for someone on the path than forging an answer. Not knowing,
        # the delivery waits for a lookup that works.
        if lapsed&.enforce?
          raise Unresolved, "its MTA-STS enforce policy has expired and the _mta-sts lookup failed (#{e.message})"
        end

        return Lookup.new(policy: cached, fetch_error: false)
      end

      return Lookup.new(policy: cached, fetch_error: false) if txt_id.nil?
      return Lookup.new(policy: cached, fetch_error: false) if cached && cached.sts_id == txt_id

      begin
        Lookup.new(policy: refresh!(domain, txt_id), fetch_error: false)
      rescue FetchError => e
        Rails.logger.warn "[mail_on_rails] MTA-STS policy fetch for #{domain} failed: #{e.message}"
        Lookup.new(policy: cached, fetch_error: true)
      end
    end

    # The id from the domain's _mta-sts TXT record, or nil when the domain
    # publishes none (multiple STSv1 records are invalid and count as none,
    # RFC 8461 section 3.1). Raises Dns::TempError on resolver failure.
    def self.published_id(domain, dns)
      records = dns.txt("_mta-sts.#{domain}").select { |t| t.strip.start_with?("v=STSv1") }
      return nil unless records.size == 1

      records.first[/;\s*id\s*=\s*([A-Za-z0-9]{1,32})\s*(?:;|\z)/, 1]
    end

    def self.refresh!(domain, sts_id)
      fields = parse(fetch_policy_body(domain))
      policy = find_or_initialize_by(domain: domain)
      policy.update!(sts_id: sts_id, mode: fields[:mode], max_age: fields[:max_age],
                     mx_patterns: fields[:mx], fetched_at: Time.current)
      policy
    end

    # The scheduled re-fetch (RefreshMtaStsPoliciesJob): asks the policy
    # host directly, without consulting the TXT record, and takes what it
    # serves now - which restarts max_age. The HTTPS answer is the
    # authenticated half of MTA-STS, so someone who can only tamper with
    # DNS can no longer wait for a cached policy to run out; they would
    # have to keep the policy host unreachable for a whole max_age. The
    # stored id stays: if the content changed, the TXT id did too, and
    # the next delivery's lookup fetches again. Raises FetchError when
    # the host does not serve a valid policy; the row is then left as it
    # was, to expire on its own schedule.
    def revalidate!
      fields = self.class.parse(self.class.fetch_policy_body(domain))
      update!(mode: fields[:mode], max_age: fields[:max_age], mx_patterns: fields[:mx], fetched_at: Time.current)
      self
    end

    # Tries the policy host's addresses in resolver order (IPv6 first on a
    # dual-stack worker) and moves to the next only when the address itself
    # is unreachable - a refused/unrouted/timed-out connect - so one broken
    # address family never turns into a "policy fetch failed" verdict.
    # Anything the server actually said (HTTP status, TLS failure, body
    # too large) is final on the first address that answered.
    def self.fetch_policy_body(domain)
      host = "mta-sts.#{domain}"
      unreachable = nil
      routable_policy_ips(host).first(MAX_POLICY_ADDRESSES).each do |address|
        return fetch_policy_body_from(host, address)
      rescue UnreachableError => e
        unreachable = e
      end
      raise unreachable
    end

    def self.fetch_policy_body_from(host, address)
      http = Net::HTTP.new(host, 443)
      # Pinning the connection to the address we validated closes the
      # rebinding TOCTOU (validate public IP, connect again, get 10.0.0.1).
      # TLS still verifies against the hostname - net/http keeps using
      # @address for SNI and certificate checks when ipaddr is set.
      http.ipaddr = address
      http.use_ssl = true # WebPKI-verified by default; a bad cert is a failed fetch
      http.open_timeout = HTTP_TIMEOUT
      http.read_timeout = HTTP_TIMEOUT
      http.max_retries = 0
      # The body cap below never sees the status line or the headers,
      # which Net::HTTP reads without any limit of its own.
      HttpReadCap.apply(http, MAX_POLICY_BYTES + HttpReadCap::HEADER_BYTES)
      body = +""
      Timeout.timeout(DEADLINE) do
        http.request_get("/.well-known/mta-sts.txt") do |response|
          raise FetchError, "HTTP #{response.code}" unless response.is_a?(Net::HTTPOK)

          # Stream and cap: Net::HTTP#get would buffer the whole body before any
          # size check, so a hostile mta-sts.<domain> - an attacker's own
          # recipient domain, valid cert and all - could stream gigabytes into a
          # delivery worker before the MAX_POLICY_BYTES gate ever ran. Reading in
          # chunks lets us abort the moment the cap is crossed.
          response.read_body do |chunk|
            body << chunk
            raise FetchError, "policy body too large" if body.bytesize > MAX_POLICY_BYTES
          end
        end
      end
      body
    rescue OpenSSL::SSL::SSLError => e
      raise FetchError, "TLS: #{e.message}"
    rescue Net::OpenTimeout, Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH,
           Errno::EADDRNOTAVAIL, Errno::ETIMEDOUT, SocketError => e
      raise UnreachableError, "#{address}: #{e.class}: #{e.message}"
    rescue Timeout::Error, IOError, SystemCallError, Net::ProtocolError => e
      raise FetchError, "#{e.class}: #{e.message}"
    end

    # The policy host's addresses in resolver order, refused outright when
    # ANY resolved address is non-routable: a mixed public/private RRset is
    # hostile by construction, not a tie to break in the attacker's favor.
    def self.routable_policy_ips(host)
      addresses = Addrinfo.getaddrinfo(host, 443, nil, :STREAM).map(&:ip_address).uniq
      raise FetchError, "#{host} resolves to no addresses" if addresses.empty?

      addresses.each do |address|
        ip = IPAddr.new(address.sub(/%.+\z/, "")) # strip any IPv6 zone id
        if NON_ROUTABLE.any? { |range| range.include?(ip) }
          raise FetchError, "#{host} resolves to non-routable address #{address}"
        end
      end
      addresses
    end

    # RFC 8461 section 3.2 key/value lines. Raises FetchError when the
    # policy is malformed - a broken policy must not silently read as
    # "no policy".
    def self.parse(body)
      fields = Hash.new { |h, k| h[k] = [] }
      body.to_s.split(/\r?\n/).each do |line|
        key, _, value = line.partition(":")
        fields[key.strip] << value.strip unless line.strip.empty?
      end

      raise FetchError, "unsupported version #{fields['version'].first.inspect}" unless fields["version"].first == "STSv1"

      mode = fields["mode"].first
      raise FetchError, "invalid mode #{mode.inspect}" unless MODES.include?(mode)

      max_age = Integer(fields["max_age"].first || "", 10) rescue nil
      raise FetchError, "invalid max_age" unless max_age&.positive?

      mx = fields["mx"].map(&:downcase).reject(&:empty?)
      raise FetchError, "no mx patterns" if mx.empty? && mode != "none"

      { mode: mode, max_age: [ max_age, MAX_AGE_CAP ].min, mx: mx }
    end

    def expired?(now: Time.current)
      fetched_at + max_age.seconds <= now
    end

    def enforce?
      mode == "enforce"
    end

    # RFC 8461 section 4.1: a pattern is an exact hostname, or "*.domain"
    # matching exactly one extra left-hand label.
    def mx_match?(host)
      host = host.to_s.downcase.chomp(".")
      mx_patterns.any? do |pattern|
        if pattern.start_with?("*.")
          suffix = pattern[2..]
          host.match?(/\A[^.]+\.#{Regexp.escape(suffix)}\z/)
        else
          host == pattern
        end
      end
    end

    # The policy reconstructed as RFC 8461 lines, for TLS-RPT's
    # policy-string field.
    def policy_lines
      [ "version: STSv1", "mode: #{mode}", *mx_patterns.map { |m| "mx: #{m}" }, "max_age: #{max_age}" ]
    end
  end
end
