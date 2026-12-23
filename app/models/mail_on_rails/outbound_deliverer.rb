require "net/smtp"
require "resolv"
require "cgi"
require "dkim"
require "mail_on_rails/sender_auth/dns"
require "mail_on_rails/outbound_data"
require "mail_on_rails/idn"
require "mail_on_rails/netserv/ip"

# Delivers one SmtpOutboundMessage to its recipient's mail server:
# resolves MX records, resolves each MX host and refuses non-routable
# addresses (vet_targets), connects to a vetted address on port 25 and
# speaks SMTP. When MAIL_ON_RAILS_SMARTHOST is set (host:port), every
# delivery is relayed through it instead - the way out while the host
# blocks port 25.
#
# Transport security is policy-driven per destination host:
#
#   - DANE (RFC 7672) when the MX RRset is DNSSEC-secure and the host
#     publishes secure usable TLSA records: TLS is required and the
#     presented chain must match a TLSA record (Dane.verify!). No
#     fallback to unauthenticated TLS or cleartext - failures defer.
#     DNSSEC is validated in process (Dnssec::Resolver, behind
#     SenderAuth::Dns#mx_answer/#tlsa), from the root trust anchor
#     down, so no resolver's AD bit is trusted and none needs to be;
#     an answer that fails validation defers the delivery.
#     MAIL_ON_RAILS_DANE=0 turns it off.
#   - MTA-STS (RFC 8461) otherwise, when the recipient domain publishes a
#     policy (MtaStsPolicy caches it): in enforce mode, only
#     policy-matched MX hosts are tried, TLS is required and
#     WebPKI-verified with hostname check. MAIL_ON_RAILS_MTA_STS=0 turns
#     it off.
#   - Opportunistic unverified STARTTLS otherwise, as plain SMTP allows -
#     unless SMTP_OUTBOUND_REQUIRE_VERIFIED_TLS=1, which upgrades this
#     tier to required, WebPKI-verified STARTTLS for every host.
#
# Smarthost transport is picked by MAIL_ON_RAILS_SMARTHOST_TLS:
# opportunistic (legacy default), starttls (required + verified), or
# smtps (implicit TLS) - AUTH credentials should never ride the
# opportunistic mode.
#
# Two sender signals modulate all of the above (RFC 8689):
#
#   - REQUIRETLS (message.requiretls, recorded at submission): every hop
#     must be verified TLS - opportunistic tiers are upgraded to required
#     WebPKI STARTTLS - and the next hop must itself advertise REQUIRETLS
#     so the promise survives relaying. A server that cannot satisfy that
#     is never given the message; if no MX can, the delivery fails
#     permanently (5.7.30) and bounces.
#   - "TLS-Required: No" header: the sender prefers delivery over
#     transport policy (e.g. a TLS-RPT report about the policy being
#     broken), so DANE/MTA-STS/verified-TLS enforcement is skipped and
#     the message rides plain opportunistic TLS. Ignored when REQUIRETLS
#     was also requested - the envelope wins.
#
# The sender's DSN requests (RFC 3461: NOTIFY/ORCPT/RET/ENVID on the
# queue row) are forwarded when the next hop advertises DSN - it then
# owns the notifications - and otherwise this host reports "relayed"
# itself (DeliverSmtpOutboundJob). The remote server's advertised SIZE is
# checked before the transfer; an oversize message fails permanently.
#
# Every attempt's TLS outcome lands in TlsRptEvent for the daily RFC 8460
# reports. Raises PermanentError (5xx, no such domain, null MX) or
# TransientError (4xx, timeouts, connection/DNS/TLS-policy failures); the
# caller decides retry/bounce. Successful delivery returns :propagated_dsn
# when the next hop accepted the DSN request, else :delivered.
module MailOnRails
  class OutboundDeliverer
    class PermanentError < StandardError; end
    class TransientError < StandardError; end
    # The next hop cannot uphold a REQUIRETLS promise (no advertisement).
    class RequiretlsUnsupported < StandardError; end
    # The message needs SMTPUTF8 (RFC 6531) and the next hop lacks it -
    # downgrading a UTF-8 envelope is not a thing, so this bounces once
    # every hop has refused.
    class Smtputf8Unsupported < StandardError; end

    # A policy demanded TLS the server couldn't or wouldn't do properly.
    class TlsPolicyError < StandardError
      attr_reader :result_type

      def initialize(message, result_type:)
        super(message)
        @result_type = result_type
      end
    end

    OPEN_TIMEOUT = 20
    READ_TIMEOUT = 60
    # MX names tried per attempt, best preference first, and addresses
    # tried per name once it is resolved (vet_targets). The MX RRset and
    # the address records behind it are the recipient domain's to write,
    # and each entry is worth an open timeout: uncapped, a few hundred
    # names pointing at black holes held one attempt for hours. Real MX
    # sets are smaller than 8, and RFC 5321 5.1 allows a limit as long as
    # "at least two addresses" are tried.
    MAX_MX_HOSTS = 8
    MAX_ADDRESSES_PER_HOST = 2

    # Wall-clock budget for the SMTP sessions of one attempt, all targets
    # together. The open and read timeouts above only bound one silence:
    # a server that sends a continuation line every 59 seconds, or reads
    # the DATA a byte at a time, never trips them. Five minutes is what
    # RFC 5321 4.5.3.2 allows one command's reply; the size allowance
    # keeps a large message deliverable over a slow link (it assumes
    # 64 KiB/s). The ceiling keeps the longest attempt under
    # SmtpOutboundMessage::STUCK_AFTER, so a row is only ever reclaimed
    # from a run that is really gone.
    SESSION_DEADLINE = 300
    DEADLINE_BYTES_PER_SECOND = 64 * 1024
    MAX_SESSION_DEADLINE = 720
    # QUIT gets a short budget of its own: the message's fate is decided
    # by then, and nothing the server says in reply changes it.
    FINISH_TIMEOUT = 10

    # Reply limits (BoundedReplies). RFC 5321 4.5.3.1.5 caps a reply line
    # at 512 octets; four times that tolerates sloppy servers. The
    # longest honest multi-line reply is an EHLO capability list of a
    # couple of dozen lines.
    MAX_REPLY_LINE_BYTES = 2048
    MAX_REPLY_LINES = 64

    # Raised into the delivering thread by Timeout when the attempt's
    # budget runs out. Deliberately not a StandardError: no rescue between
    # the socket and send_via (net-smtp's, OpenSSL's, ours) may swallow it
    # and read on.
    class DeadlineExceeded < Exception; end # rubocop:disable Lint/InheritException

    # How one destination host must be spoken to: :dane (with the usable
    # TLSA records), :sts_enforce, or :opportunistic.
    HostPolicy = Struct.new(:mode, :tlsa_records, keyword_init: true)
    Resolved = Struct.new(:hosts, :secure, :fallback, keyword_init: true)

    # Bounds what one SMTP reply may cost. net-smtp reads a reply with an
    # unlimited readline, in a loop that runs for as long as the server
    # keeps sending continuation lines: a line with no terminator, or an
    # endless "220-", grows the buffer at whatever rate the server sends.
    # Mixed into every client build_smtp makes. The limit is enforced by
    # net-protocol's readuntil(limit:), which refuses before buffering
    # more than one read past it.
    module BoundedReplies
      private

      def recv_response
        buf = +""
        continuations = 0
        loop do
          line = @socket.readuntil("\n", limit: MAX_REPLY_LINE_BYTES).chop
          buf << line << "\n"
          break unless line[3, 1] == "-"

          continuations += 1
          if continuations > MAX_REPLY_LINES
            raise Net::SMTPUnknownError, "reply of more than #{MAX_REPLY_LINES} continuation lines refused"
          end
        end
        Net::SMTP::Response.parse(buf)
      rescue Net::ReadLimitExceeded
        raise Net::SMTPUnknownError, "reply line of more than #{MAX_REPLY_LINE_BYTES} bytes refused"
      end
    end

    # Net::SMTP that DANE-verifies the peer chain right after the TLS
    # handshake, before any SMTP command (or the message) crosses the
    # socket. Raising SSLError here reads as "this host failed TLS" to the
    # delivery loop, which moves on to the next MX.
    class DaneSmtp < Net::SMTP
      attr_accessor :dane_records, :dane_hostname

      private

      def tlsconnect(socket, context)
        ssl = super
        begin
          Dane.verify!(dane_records, ssl.peer_cert, ssl.peer_cert_chain, hostname: dane_hostname)
        rescue Dane::VerifyError => e
          begin
            ssl.close
          rescue StandardError
            nil
          end
          raise OpenSSL::SSL::SSLError, "DANE verification failed for #{dane_hostname}: #{e.message}"
        end
        ssl
      end
    end

    def self.deliver(message)
      new.deliver(message)
    end

    def initialize(dns: MailOnRails::SenderAuth::Dns.shared)
      @dns = dns
    end

    def deliver(message)
      # "TLS-Required: No" trades policy for deliverability (RFC 8689
      # 4.2.1) - unless the envelope carried REQUIRETLS, which wins.
      relaxed = !message.requiretls? && tls_required_no?(message)
      @deadline = monotonic_now + session_budget(message)
      return deliver_via_smarthost(message) if smarthost

      @carrying_report = message.aggregate_report?

      # DNS wants A-labels; an SMTPUTF8 envelope may carry a U-label.
      domain = MailOnRails::Idn.to_ascii(message.domain.to_s.downcase)
      sts = relaxed ? MtaStsPolicy::NONE : sts_lookup(domain)
      if sts.fetch_error
        record_event(domain, "sts", result: "sts-policy-fetch-error",
                                    detail: "advertised MTA-STS policy could not be fetched")
      end

      resolved = mx_hosts(domain)
      hosts = resolved.hosts
      if sts.policy&.enforce?
        hosts = hosts.select { |(host, _port)| sts.policy.mx_match?(host) }
        if hosts.empty?
          record_event(domain, "sts", result: "validation-failure",
                                      detail: "no MX host matches the MTA-STS policy")
          raise TransientError, "#{domain}: no MX host matches its MTA-STS enforce policy"
        end
      end

      # Hosts that resolve nowhere usable are skipped up front; their
      # reasons join the per-host errors so a deferral names them.
      targets, errors = vet_targets(hosts)
      requiretls_refusals = 0
      smtputf8_refusals = 0
      targets.each do |(host, port, address)|
        policy = HostPolicy.new(mode: :opportunistic)
        begin
          policy = if relaxed
            HostPolicy.new(mode: :relaxed)
          else
            host_policy(host, sts, dane_eligible: resolved.secure || resolved.fallback)
          end
          # REQUIRETLS upgrades the unverified tier: the promise needs an
          # authenticated server, not just an encrypted socket.
          policy = HostPolicy.new(mode: :requiretls) if message.requiretls? && policy.mode == :opportunistic
          outcome = send_via(host, port, message, policy: policy, address: address)
          record_outcome(domain, host, policy, sts)
          return outcome
        rescue Net::SMTPFatalError, Net::SMTPSyntaxError => e
          # A 5xx from a live server is authoritative for this recipient -
          # trying the next MX would just get another rejection.
          raise PermanentError, "#{host}: #{e.message.strip}"
        rescue RequiretlsUnsupported => e
          requiretls_refusals += 1
          errors << "#{host}: #{e.message}"
        rescue Smtputf8Unsupported => e
          smtputf8_refusals += 1
          errors << "#{host}: #{e.message}"
        rescue TlsPolicyError => e
          record_outcome(domain, host, policy, sts, result: e.result_type, detail: e.message)
          errors << "#{host}: #{e.message}"
        rescue OpenSSL::SSL::SSLError => e
          record_outcome(domain, host, policy, sts, result: "validation-failure",
                                                    detail: "#{e.class}: #{e.message.strip}")
          errors << "#{host}: #{e.class}: #{e.message.strip}"
        rescue Net::SMTPServerBusy, Net::SMTPUnknownError, Net::SMTPAuthenticationError,
               IOError, SystemCallError, SocketError, Timeout::Error => e
          # SocketError covers resolution: an MX name with no usable
          # address (or none this host can reach) is this host's failure,
          # not the message's - move on to the next MX.
          errors << "#{host}: #{e.class}: #{e.message.strip}"
        rescue MailOnRails::SenderAuth::Dns::TempError => e
          errors << "#{host}: TLSA lookup failed: #{e.message}"
        end
      end

      # Every reachable server refusing the promise is a final answer -
      # retrying cannot conjure REQUIRETLS support (RFC 8689 4.2.1).
      if requiretls_refusals.positive? && requiretls_refusals == errors.size
        raise PermanentError, "5.7.30 REQUIRETLS requested by sender but not supported: #{errors.last}"
      end
      # Same finality for an internationalized envelope: RFC 6531 has no
      # downgrade, so a destination with no SMTPUTF8 hop cannot ever take
      # this message.
      if smtputf8_refusals.positive? && smtputf8_refusals == errors.size
        raise PermanentError, "5.6.7 message requires SMTPUTF8 but no server for #{domain} supports it: #{errors.last}"
      end

      raise TransientError, errors.last || "no servers to try"
    end

    private

    def smarthost
      spec = MailOnRails::Settings.static(:smarthost)
      return nil if spec.blank?

      host, port = spec.split(":")
      [ host, Integer(port || 25) ]
    end

    # The smarthost is our own trusted relay on a private path: public
    # destination policies and TLS-RPT telemetry do not apply, but its
    # transport is still configurable - AUTH credentials over unverified
    # opportunistic TLS invite a credential-stealing MITM, so smarthost_auth
    # withholds them unless the transport verifies the peer.
    SMARTHOST_POLICY_MODES = {
      "opportunistic" => :opportunistic,
      "starttls" => :smarthost_starttls,
      "smtps" => :smarthost_smtps
    }.freeze

    def deliver_via_smarthost(message)
      host, port = smarthost
      mode = SMARTHOST_POLICY_MODES.fetch(MailOnRails::Settings.static(:smarthost_tls), :opportunistic)
      # A REQUIRETLS promise cannot ride an unverified smarthost hop; the
      # transport is operator configuration, so defer until it is fixed
      # (or the queue exhausts and the sender learns via the bounce).
      if message.requiretls? && !verified_smarthost_transport?(mode)
        raise TransientError, "#{host}: REQUIRETLS requested but MAIL_ON_RAILS_SMARTHOST_TLS="                               "#{MailOnRails::Settings.static(:smarthost_tls)} does not verify TLS"
      end

      send_via(host, port, message, policy: HostPolicy.new(mode: mode), auth: smarthost_auth(mode))
    rescue RequiretlsUnsupported => e
      raise TransientError, "#{host}: #{e.message}"
    rescue Smtputf8Unsupported => e
      # The smarthost is operator configuration; defer rather than bounce
      # so an upgrade (or a route change) can still deliver the message.
      raise TransientError, "#{host}: #{e.message}"
    rescue TlsPolicyError => e
      raise TransientError, "#{host}: #{e.message}"
    rescue Net::SMTPFatalError, Net::SMTPSyntaxError => e
      raise PermanentError, "#{host}: #{e.message.strip}"
    rescue Net::SMTPServerBusy, Net::SMTPUnknownError, Net::SMTPAuthenticationError,
           OpenSSL::SSL::SSLError, IOError, SystemCallError, SocketError, Timeout::Error => e
      raise TransientError, "#{host}: #{e.class}: #{e.message.strip}"
    end

    # Withholding rather than sending turns the misconfiguration into a
    # visible AUTH-required rejection at the smarthost instead of a silent
    # credential leak to whoever sits on the path.
    def smarthost_auth(mode)
      user = MailOnRails::Settings.static(:smarthost_user)
      return {} unless user.present?

      unless verified_smarthost_transport?(mode)
        Rails.logger.error "[mail_on_rails] smarthost AUTH withheld: " \
                           "MAIL_ON_RAILS_SMARTHOST_TLS=opportunistic does not verify TLS " \
                           "(set starttls or smtps)"
        return {}
      end

      { user: user,
        secret: MailOnRails::Settings.static(:smarthost_password), authtype: :plain }
    end

    # Opportunistic mode normally builds an unverified (or absent) TLS
    # session; smtp_outbound_require_verified_tls upgrades even that path
    # to verified STARTTLS in build_smtp, which makes it safe for AUTH.
    def verified_smarthost_transport?(mode)
      mode != :opportunistic || MailOnRails::Settings[:smtp_outbound_require_verified_tls]
    end

    def mx_hosts(domain)
      answer = @dns.mx_answer(domain)
      # Ties are shuffled (rand tiebreaker) so repeated deliveries spread
      # across a destination's equal-preference MX pool per RFC 5321.
      names = answer.records.sort_by { |(preference, _host)| [ preference, rand ] }.map(&:last)

      # RFC 7505 null MX: the domain declares it never accepts mail.
      raise PermanentError, "#{domain} does not accept mail (null MX)" if names == [ "" ] || names == [ "." ]
      # RFC 5321: no MX records means fall back to the domain's own A record.
      fallback = names.empty?
      names = [ domain ] if fallback

      Resolved.new(hosts: names.map { |h| [ h, 25 ] }, secure: answer.secure, fallback: fallback)
    rescue MailOnRails::SenderAuth::Dns::TempError => e
      raise TransientError, "DNS lookup for #{domain} failed: #{e.message}"
    end

    # Resolves each MX host to the addresses delivery will connect to and
    # drops the non-routable ones (Netserv::NON_ROUTABLE). The MX RRset is
    # the recipient's DNS: without this, anyone who can get a message
    # queued (an authenticated sender, a vacation reply to a hostile
    # return path) points the delivery worker's port-25 connect at any
    # address on its own network - and the container network is a ULA
    # inside fc00::/7. Connecting to the vetted address rather than the
    # name closes the rebind race; TLS, MTA-STS and DANE keep verifying
    # the MX NAME (send_via passes both). A records before AAAA: pinning
    # an address forgoes Happy Eyeballs, and a host whose v6 egress is
    # filtered would otherwise wait out an open timeout per hop. Returns
    # [[host, port, address], ...] plus one skip reason per host that had
    # no usable address. Only the first MAX_MX_HOSTS names are looked at
    # (the caller passes them best preference first). The smarthost never
    # comes through here - it is operator configuration, and on a private
    # path by design.
    def vet_targets(hosts)
      targets = []
      skipped = []
      hosts.first(MAX_MX_HOSTS).each do |(host, port)|
        addresses = begin
          @dns.a(host) + @dns.aaaa(host)
        rescue MailOnRails::SenderAuth::Dns::TempError => e
          skipped << "#{host}: address lookup failed: #{e.message}"
          next
        end
        routable = addresses.select { |address| Netserv.routable?(address) }
        if addresses.empty?
          skipped << "#{host}: no address records"
        elsif routable.empty?
          skipped << "#{host}: resolves only to non-routable addresses (#{addresses.join(", ")}) - refused"
        end
        routable.first(MAX_ADDRESSES_PER_HOST).each { |address| targets << [ host, port, address ] }
      end
      [ targets, skipped ]
    end

    def sts_lookup(domain)
      return MtaStsPolicy::NONE unless MailOnRails::Settings[:mta_sts]

      MtaStsPolicy.lookup(domain, dns: @dns)
    rescue MtaStsPolicy::Unresolved => e
      # The one lookup outcome that must not read as "no policy".
      raise TransientError, "#{domain}: #{e.message}"
    rescue StandardError => e
      # Policy lookup must never take delivery down with it.
      Rails.logger.error "[mail_on_rails] MTA-STS lookup for #{domain} failed: #{e.class}: #{e.message}"
      MtaStsPolicy::NONE
    end

    # DANE eligibility needs a DNSSEC-secure path to the host name: a
    # secure MX RRset, or the implicit A fallback where the host name comes
    # from the recipient address itself rather than DNS. The TLSA answer
    # must then itself be secure. A secure TLSA RRset with only unusable
    # records makes the host undeliverable rather than downgrading
    # (RFC 7671 section 4.1).
    def host_policy(host, sts, dane_eligible:)
      if dane_enabled? && dane_eligible
        answer = @dns.tlsa("_25._tcp.#{host}")
        if answer.secure && answer.records.any?
          usable = Dane.usable_records(answer.records)
          if usable.empty?
            raise TlsPolicyError.new("secure TLSA RRset for #{host} contains no usable records",
                                     result_type: "tlsa-invalid")
          end

          return HostPolicy.new(mode: :dane, tlsa_records: usable)
        end
      end

      return HostPolicy.new(mode: :sts_enforce) if sts.policy&.enforce?

      HostPolicy.new(mode: :opportunistic)
    end

    def dane_enabled?
      MailOnRails::Settings[:dane]
    end

    # +address+ is the vetted IP to connect to (vet_targets); +host+ stays
    # the name every TLS/DANE check is made against. The smarthost passes
    # no address and is connected by name.
    #
    # The session runs against what is left of the attempt's budget
    # (@deadline, set in deliver). Running out is a TransientError, which
    # deliver does not rescue: the attempt ends there instead of handing
    # the next target a fresh allowance. QUIT sits outside the budget
    # with its own (quietly_finish), so a server that stalls its goodbye
    # can neither undo an accepted message nor replace the error that
    # decided a refused one. Everything that reads the database (the
    # signing key, the HELO name, the VERP account check) happens before
    # the clock is armed: the deadline is raised into this thread from
    # outside, and only socket I/O should be what it interrupts.
    def send_via(host, port, message, policy:, auth: {}, address: host)
      data = signed(message)
      return_path = verp_return_path(message, data)
      helo = helo_host
      smtp = build_smtp(host, port, policy, address: address)
      smtp.open_timeout = OPEN_TIMEOUT
      smtp.read_timeout = READ_TIMEOUT
      begin
        within_deadline(host) do
          session = smtp.start(helo: helo, **auth)
          transfer(session, host, message, data, return_path)
        end
      ensure
        quietly_finish(smtp)
      end
    rescue Net::SMTPUnsupportedCommand => e
      # Only raised here by starttls: :always, i.e. under a TLS-requiring
      # policy - the server not offering STARTTLS is a policy failure.
      raise TlsPolicyError.new("#{host} does not offer STARTTLS (#{e.message.strip})",
                               result_type: "starttls-not-supported")
    end

    def transfer(session, host, message, data, return_path)
      # RFC 8689 4.2.1: the promise must not be handed to a hop that
      # cannot carry it onward.
      if message.requiretls? && !session.capable?("REQUIRETLS")
        raise RequiretlsUnsupported, "#{host} does not advertise REQUIRETLS"
      end

      # RFC 6531 3.7.1: an internationalized message only goes to a hop
      # that advertises SMTPUTF8 - there is no downgrade.
      if needs_smtputf8?(message) && !session.capable?("SMTPUTF8")
        raise Smtputf8Unsupported, "#{host} does not advertise SMTPUTF8"
      end

      # RFC 1870: a message the server has already declared too big
      # earns its 552 without the transfer (and without burning retries
      # - the limit will not shrink).
      limit = Array(session.capabilities["SIZE"]).first.to_i
      if limit.positive? && data.bytesize > limit
        raise PermanentError, "#{host}: message (#{data.bytesize} bytes) exceeds the server's " \
                              "advertised SIZE limit (#{limit})"
      end

      propagate_dsn = dsn_requested?(message) && session.capable?("DSN")
      session.send_message(data, envelope_sender(message, propagate_dsn: propagate_dsn, address: return_path),
                           envelope_recipient(message, propagate_dsn: propagate_dsn))
      propagate_dsn ? :propagated_dsn : :delivered
    end

    def within_deadline(host, &block)
      remaining = @deadline ? @deadline - monotonic_now : SESSION_DEADLINE
      raise TransientError, "#{host}: not tried, the attempt's time budget was already spent" unless remaining.positive?

      Timeout.timeout(remaining, DeadlineExceeded, &block)
    rescue DeadlineExceeded
      raise TransientError, "#{host}: SMTP session abandoned, the attempt ran past its time budget"
    end

    def session_budget(message)
      allowance = message.data.to_s.bytesize / DEADLINE_BYTES_PER_SECOND
      [ SESSION_DEADLINE + allowance, MAX_SESSION_DEADLINE ].min
    end

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # A message needs SMTPUTF8 when its envelope carries non-ASCII, or
    # when the submitter declared it and the headers actually use it
    # (RFC 6531 3.7.1 lets a relay drop the declaration for mail that is
    # plain ASCII throughout - a client that always declares must not
    # confine its ASCII mail to SMTPUTF8-capable destinations).
    def needs_smtputf8?(message)
      return true unless message.recipient.to_s.ascii_only? && message.mail_from.to_s.ascii_only?
      return false unless message.try(:smtputf8?)

      !message.data.to_s.b.partition(/\r?\n\r?\n/).first.ascii_only?
    end

    # MAIL FROM with its ESMTP parameters: REQUIRETLS rides every hop that
    # advertises it (checked above); RET/ENVID ride when the hop takes
    # over the DSN request. SMTPUTF8 rides when the message needs it
    # (only ever sent to hops that advertise it - see send_via). +address+
    # overrides the return path itself (the VERP rewrite); nil keeps the
    # submitted envelope sender.
    def envelope_sender(message, propagate_dsn:, address: nil)
      sender = address || message.mail_from.to_s
      params = []
      params << "REQUIRETLS" if message.requiretls?
      params << "SMTPUTF8" if needs_smtputf8?(message)
      if propagate_dsn
        params << "RET=#{message.dsn_ret}" if message.dsn_ret.present?
        params << "ENVID=#{message.dsn_envid}" if message.dsn_envid.present?
      end
      params.any? ? Net::SMTP::Address.new(sender, *params) : sender
    end

    # VERP for list mail and aggregate reports: the return path becomes a
    # signed per-message bounce+ address at the sender's domain
    # (VerpAddress), so any asynchronous bounce attributes itself no
    # matter how mangled its body. List mail is the same gate as the
    # unsubscribe injection - messages that carry List-ID (composer-set,
    # or stamped for a mailing_list account); DMARC/TLS-RPT reports
    # qualify by their sender (SmtpOutboundMessage#aggregate_report?),
    # because a report bouncing back into dmarc@ is exactly the loop
    # AggregateReport describes. Either way the bounce@ account must
    # exist to receive what comes back. Personal mail keeps its normal
    # return path: its bounces belong in the author's inbox, read by a
    # human. nil = no rewrite. Best-effort.
    def verp_return_path(message, data)
      return nil unless MailOnRails::Settings[:smtp_verp]
      list_mail = data.partition("\r\n\r\n").first.split(/\r\n(?![ \t])/)
                      .any? { |h| h.match?(HeaderField.matcher("List-ID")) }
      return nil unless list_mail || message.aggregate_report?

      sender_domain = message.mail_from.to_s.split("@").last.to_s.strip.downcase
      return nil if sender_domain.blank?
      return nil unless EmailAccount.exists?(email: "#{Domain::BOUNCE_LOCAL_PART}@#{sender_domain}")

      VerpAddress.encode(message)
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] VERP return path for outbound #{message.id} failed: #{e.class}: #{e.message}"
      nil
    end

    def envelope_recipient(message, propagate_dsn:)
      params = []
      if propagate_dsn
        params << "NOTIFY=#{message.dsn_notify}" if message.dsn_notify.present?
        params << "ORCPT=#{message.dsn_orcpt}" if message.dsn_orcpt.present?
      end
      params.any? ? Net::SMTP::Address.new(message.recipient, *params) : message.recipient
    end

    def dsn_requested?(message)
      message.dsn_ret.present? || message.dsn_envid.present? ||
        message.dsn_notify.present? || message.dsn_orcpt.present?
    end

    # RFC 8689 4.2.1: the sender prefers delivery over TLS policy for this
    # message (typical for TLS-RPT reports about the policy being broken).
    def tls_required_no?(message)
      header_block = message.data.to_s.b.partition(/\r?\n\r?\n/).first
      header_block.split(/\r?\n(?![ \t])/).any? { |h| h.match?(/\ATLS-Required:[ \t]*No[ \t]*\z/i) }
    end

    # A server that rejects the sender often slams the connection right
    # after its 5xx (Microsoft's 5.7.1 block-list rejection does), so the
    # QUIT raises a read error. net-smtp's block form runs that QUIT in an
    # ensure, where the new exception would REPLACE an in-flight
    # SMTPFatalError - the outbox then shows "SSL_read: unexpected eof"
    # and retries forever instead of the 550 that names the real problem.
    # By QUIT time the message's fate is already decided (rejected, or
    # accepted - where a cleanup failure must not trigger a re-send), so
    # cleanup errors are swallowed - a reply that outlasts FINISH_TIMEOUT
    # included (Timeout::Error is a StandardError; finish closes the
    # socket on its way out either way).
    def quietly_finish(smtp)
      Timeout.timeout(FINISH_TIMEOUT) { smtp.finish }
    rescue StandardError
      nil
    end

    # The socket goes to +address+; certificate hostname verification (and
    # SNI, which net-smtp derives from tls_hostname) and the DANE match
    # are against +host+, the MX name - an IP is never what a certificate
    # or TLSA record names. The unverified modes pass tls_hostname too:
    # nothing is checked against it there, but it is what SNI carries,
    # and a server that picks its certificate by SNI, or refuses a
    # malformed server name, fails the handshake when handed an IP
    # literal. Every client reads its replies through BoundedReplies.
    def build_smtp(host, port, policy, address: host)
      smtp_client(host, port, policy, address).extend(BoundedReplies)
    end

    def smtp_client(host, port, policy, address)
      case policy.mode
      when :requiretls
        # Same verified-WebPKI STARTTLS as MTA-STS enforce - REQUIRETLS
        # needs an authenticated server, not merely an encrypted socket.
        smtp = Net::SMTP.new(address, port, tls_hostname: host)
        smtp.enable_starttls(pkix_ssl_context)
        smtp
      when :relaxed
        # "TLS-Required: No": plain opportunistic, bypassing even the
        # smtp_outbound_require_verified_tls upgrade below.
        Net::SMTP.new(address, port, starttls: :auto, tls_verify: false, tls_hostname: host)
      when :dane
        smtp = DaneSmtp.new(address, port, tls_hostname: host)
        smtp.dane_records = policy.tlsa_records
        smtp.dane_hostname = host
        smtp.enable_starttls(dane_ssl_context)
        smtp
      when :sts_enforce, :smarthost_starttls
        smtp = Net::SMTP.new(address, port, tls_hostname: host)
        smtp.enable_starttls(pkix_ssl_context)
        smtp
      when :smarthost_smtps
        smtp = Net::SMTP.new(address, port, tls_hostname: host)
        smtp.enable_tls(pkix_ssl_context)
        smtp
      else
        if MailOnRails::Settings[:smtp_outbound_require_verified_tls]
          smtp = Net::SMTP.new(address, port, tls_hostname: host)
          smtp.enable_starttls(pkix_ssl_context)
          smtp
        else
          Net::SMTP.new(address, port, starttls: :auto, tls_verify: false, tls_hostname: host)
        end
      end
    end

    # DANE replaces WebPKI entirely: the handshake accepts any chain and
    # DaneSmtp#tlsconnect enforces the TLSA match itself (name and expiry
    # checks per usage live in Dane, not OpenSSL).
    def dane_ssl_context
      context = OpenSSL::SSL::SSLContext.new
      context.set_params(verify_mode: OpenSSL::SSL::VERIFY_NONE, verify_hostname: false)
      harden(context)
    end

    # MTA-STS enforce mode is WebPKI: system trust store, hostname
    # verification against the MX host (SNI is set by net-smtp from
    # tls_hostname).
    #
    # The name must be matched by a subjectAltName. OpenSSL falls back to
    # the subject's CN when a certificate carries no DNS name at all,
    # which RFC 8461 section 4.1 rules out for MTA-STS (and RFC 6125
    # deprecates everywhere); requiring the leaf to carry one leaves the
    # hostname check, which runs first, nothing to fall back to. No
    # publicly trusted CA has issued a certificate without one in years.
    def pkix_ssl_context
      context = OpenSSL::SSL::SSLContext.new
      context.set_params # VERIFY_PEER + verify_hostname + default cert store
      context.verify_callback = lambda do |verified, store_context|
        next verified unless verified && store_context.error_depth.zero?
        next true if dns_subject_alt_name?(store_context.current_cert)

        store_context.error = OpenSSL::X509::V_ERR_HOSTNAME_MISMATCH
        false
      end
      harden(context)
    end

    # GeneralName's dNSName is context tag 2 (RFC 5280 4.2.1.6). Read from
    # the DER, not the printed form, which other name types can imitate.
    def dns_subject_alt_name?(certificate)
      extension = certificate.extensions.find { |candidate| candidate.oid == "subjectAltName" }
      return false unless extension

      OpenSSL::ASN1.decode(extension.value_der).value.any? { |name| name.tag == 2 && name.tag_class == :CONTEXT_SPECIFIC }
    rescue OpenSSL::ASN1::ASN1Error, NoMethodError
      false
    end

    # The same TLS 1.2+ AEAD-only floor the listeners pin (Netserv::Tls
    # .context): a policy-verified session downgraded to a legacy
    # protocol or CBC suite would undercut what DANE/MTA-STS promised.
    # Only these enforcing contexts are pinned - the opportunistic path
    # deliberately takes whatever TLS the destination has, since its
    # alternative is cleartext, not failure.
    def harden(context)
      context.min_version = OpenSSL::SSL::TLS1_2_VERSION
      context.ciphers = "ECDHE+AESGCM:ECDHE+CHACHA20"
      context
    end

    # One TlsRptEvent per policy that governed the attempt: a DANE attempt
    # reports under tlsa, a domain with an MTA-STS policy (enforce or
    # testing) under sts, and a bare failure still counts under
    # no-policy-found so the domain owner sees it once they publish a
    # TLSRPT record. result nil is a successful session.
    def record_outcome(domain, host, policy, sts, result: nil, detail: nil)
      types = []
      types << "tlsa" if policy.mode == :dane
      types << "sts" if sts.policy
      types = [ "no-policy-found" ] if types.empty?
      types.each do |type|
        record_event(domain, type, mx: host, result: result, detail: detail)
      end
    end

    # Nothing is recorded for a session that carried one of our own
    # DMARC / TLS-RPT reports: the event would put the destination in
    # tomorrow's TLS-RPT run, whose delivery is another session with the
    # same destination, and so on nightly with no real mail involved
    # (see AggregateReport). What the destination's owner wants to know
    # is how mail to them fares, and a report is not that.
    def record_event(domain, type, mx: nil, result: nil, detail: nil)
      return if @carrying_report

      TlsRptEvent.record!(policy_domain: domain, policy_type: type, mx: mx,
                          result_type: result, detail: detail)
    end

    # DKIM-signs with the From: HEADER domain's key - that is the domain
    # DMARC checks alignment against, so signing with the envelope sender
    # would not align whenever the two differ. Falls back to the envelope
    # domain when the header is missing or unparseable.
    #
    # Failure policy (smtp_dkim_required, default on): a HOSTED domain -
    # one with a Domain record - whose signing fails (blank/unreadable
    # key, malformed message) defers via TransientError, so the outbound
    # queue retries with backoff and bounces to the author on exhaustion.
    # Sending it unsigned would quietly break DMARC alignment for a
    # domain we promised to align; a bounce tells someone. A domain with
    # NO Domain record still sends unsigned, loudly - that is a setup gap
    # (the domain was never added), not a signing failure, and holding
    # its mail hostage teaches the operator nothing a log line doesn't.
    #
    # Canonicalizes first (strip NUL, CRLF-only line endings) so a stored
    # smuggling probe cannot ride out as a DATA terminator. DKIM covers
    # the bytes we actually put on the wire.
    def signed(message)
      data = ensure_required_headers(OutboundData.canonicalize(message.data), message)
      data = inject_list_id(data, message)
      data = inject_list_unsubscribe(data, message)
      domain = signing_domain(data, message.mail_from)
      return data if domain.blank?

      record = Domain.find_by(name: domain)
      if record.nil?
        Rails.logger.warn "[mail_on_rails] outbound to <#{message.recipient}> goes out UNSIGNED: " \
                          "#{domain} has no Domain record - add it in the Domains UI to generate a DKIM key"
        return data
      end
      if record.dkim_private_key.blank?
        return unsigned_or_defer(data, message, domain, "the Domain record has no DKIM key")
      end

      Dkim.sign(data,
                domain: domain,
                selector: record.dkim_selector,
                private_key: OpenSSL::PKey.read(record.dkim_private_key))
    rescue TransientError
      raise
    rescue StandardError => e
      data ||= OutboundData.canonicalize(message.data)
      unsigned_or_defer(data, message, domain, "signing failed (#{e.class}: #{e.message})")
    end

    # RFC 5322 3.6 requires Date, and mail without a Message-ID is
    # filtered hard at the major providers. As the MSA we may supply both
    # (RFC 6409 8.2/8.3) - before signing, so DKIM covers them. Both are
    # derived from the queue row rather than the clock: a retry (or a
    # redelivery after a lost 250) must carry the same Message-ID and
    # Date as the earlier attempt, or receivers can't collapse the
    # duplicate. A missing From: can't be invented - it just gets a loud
    # log line (DKIM alignment falls back to the envelope domain).
    def ensure_required_headers(data, message)
      headers = data.partition("\r\n\r\n").first.split(/\r\n(?![ \t])/)
      missing_mid = headers.none? { |h| h.match?(HeaderField.matcher("Message-ID")) }
      missing_date = headers.none? { |h| h.match?(HeaderField.matcher("Date")) }
      if headers.none? { |h| h.match?(HeaderField.matcher("From")) }
        Rails.logger.warn "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> has no From: header"
      end
      return data unless missing_mid || missing_date

      injected = +""
      if missing_mid
        digest = OpenSSL::Digest::SHA256.hexdigest(data)[0, 16]
        injected << "Message-ID: <mor-#{message.id}-#{digest}@#{helo_host}>\r\n"
      end
      injected << "Date: #{(message.created_at || Time.current).rfc2822}\r\n" if missing_date
      Rails.logger.info "[mail_on_rails] outbound #{message.id}: injected " \
                        "#{[ (:message_id if missing_mid), (:date if missing_date) ].compact.join(" and ")} " \
                        "header(s) before signing"
      injected + data
    end

    # The unsigned-outbound policy fork for a hosted domain: defer when
    # DKIM is required (the queue's backoff/bounce takes it from there),
    # send unsigned with a loud warning when the operator opted out.
    def unsigned_or_defer(data, message, domain, reason)
      if MailOnRails::Settings[:smtp_dkim_required]
        raise TransientError, "DKIM signing for #{domain} is required but #{reason} - " \
                              "deferring delivery to <#{message.recipient}> (SMTP_DKIM_REQUIRED=0 sends unsigned)"
      end

      Rails.logger.warn "[mail_on_rails] outbound to <#{message.recipient}> goes out UNSIGNED: #{reason}"
      data
    end

    def signing_domain(data, mail_from)
      header_from = begin
        (Mail.read_from_string(data.to_s).from || []).first
      rescue StandardError
        nil
      end
      domain = header_from.to_s.split("@").last.to_s.strip.downcase
      domain = mail_from.to_s.split("@").last.to_s.strip.downcase if domain.blank?
      domain.presence
    end

    # An account flagged mailing_list declares everything it sends to BE
    # list mail: outbound messages without a List-ID get one stamped,
    # derived from the account address (RFC 2919's local.domain
    # convention) - which is exactly the marker inject_list_unsubscribe
    # keys on, so the one-click headers follow automatically. Unflagged
    # senders keep the old contract: the composing client's own List-ID
    # decides. A composer-provided List-ID always wins. Best-effort like
    # the other injections.
    def inject_list_id(data, message)
      sender = message.mail_from.to_s.strip.downcase
      return data if sender.empty?

      # The envelope sender may be an alias of the flagged account.
      account = EmailAccount.find_by(email: sender) || EmailAlias.exact.find_by(email: sender)&.email_account
      return data unless account&.mailing_list?

      headers = data.partition("\r\n\r\n").first.split(/\r\n(?![ \t])/)
      return data if headers.any? { |h| h.match?(HeaderField.matcher("List-ID")) }

      local, _, domain = sender.partition("@")
      "List-ID: <#{local.gsub(/[^a-z0-9._-]/, "-")}.#{domain}>\r\n" + data
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] List-ID injection failed for outbound #{message.id}: " \
                         "#{e.class}: #{e.message}"
      data
    end

    # List-Unsubscribe / List-Unsubscribe-Post for outbound list mail -
    # the Gmail/Yahoo bulk-sender mandate (RFC 8058 one-click). Gated hard:
    # only messages that declare themselves list mail (a List-ID header)
    # from a hosted sender domain, and never over headers the composer
    # already provided. Personal mail is never touched. Injected before
    # signing because RFC 8058 requires the headers under the DKIM
    # signature. The https target is the engine's anonymous
    # UnsubscribesController; the mailto: is the domain's unsubscribe@
    # ingestion account - both authorize purely via the signed token.
    # Best-effort: an injection bug must not take delivery down.
    def inject_list_unsubscribe(data, message)
      return data unless MailOnRails::Settings[:smtp_list_unsubscribe]

      headers = data.partition("\r\n\r\n").first.split(/\r\n(?![ \t])/)
      return data unless headers.any? { |h| h.match?(HeaderField.matcher("List-ID")) }
      return data if headers.any? { |h| h.match?(HeaderField.matcher("List-Unsubscribe")) }

      sender_domain = message.mail_from.to_s.split("@").last.to_s.strip.downcase
      return data if sender_domain.blank? || !Domain.exists?(name: sender_domain)

      token = CGI.escape(UnsubscribeToken.generate(recipient: message.recipient, sender: message.mail_from))
      targets = []
      targets << "<https://#{web_host}/unsubscribe/#{token}>" if web_host
      targets << "<mailto:#{Domain::UNSUBSCRIBE_LOCAL_PART}@#{sender_domain}?subject=unsubscribe%3A#{token}>"
      injected = +"List-Unsubscribe: #{targets.join(", ")}\r\n"
      # One-click (RFC 8058) is https-only; without a web host the mailto
      # alone still satisfies RFC 2369.
      injected << "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n" if web_host
      injected + data
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] List-Unsubscribe injection failed for outbound #{message.id}: " \
                         "#{e.class}: #{e.message}"
      data
    end

    # Where the one-click endpoint is reachable - the host serving this
    # app's web UI (same source DnsPublisher uses for the MTA-STS CNAME).
    # Blank means "no https endpoint": mailto-only injection.
    def web_host
      ENV["MAIL_ON_RAILS_WEB_HOST"].to_s.strip.downcase.presence
    end

    # What we announce in EHLO. Remote servers check this resolves back to
    # us, so production sets it to the public mail hostname (Settings page
    # or SMTP_HELO_HOST).
    def helo_host
      Setting.effective_smtp_helo_hostname
    end
  end
end
