require "mail_on_rails/clamav_scanner"
require "mail_on_rails/rspamd_analyzer"
require "mail_on_rails/ingress_seal"
require "mail_on_rails/idn"
require "mail_on_rails/sender_auth/dmarc"
require "mail_on_rails/sender_auth/from_header"

# Delivers inbound mail into the INBOX of every local account named in the
# X-Original-To envelope headers stamped by the in-process SMTP server
# (Store::SmtpBackend#stamp). Routing follows the SMTP RCPT list only -
# To/Cc/Bcc headers inside DATA are display metadata and must not add
# recipients the edge never accepted (a forged Bcc must not reach another
# user's mailbox). SMTP Bcc is captured because every RCPT TO is stamped.
#
# Trust boundary: the SMTP edge stamps the connection facts it alone can
# know - Return-Path, X-Original-To, X-MailOnRails-Authenticated / -Client-Ip
# / -Helo - after stripping any forged copies from the submitted DATA, and
# this mailroom trusts those (it can't re-derive them; it never saw the
# wire). It does NOT trust any inbound *verdict* header
# (X-MailOnRails-Auth-Results / -Scan / -Virus): the edge never produces
# those, so a copy arriving on the wire could only be forged and must not
# be allowed to skip our checks. The mailroom recomputes both verdicts
# itself, unconditionally:
#   - Sender-auth (SPF/DKIM/DMARC) via rspamd from the stamped connection
#     facts, when SMTP_RSPAMD_ADDR is set;
#   - Virus scanning via clamav (SMTP_CLAMAV_ADDR; the schema default is
#     "" = off, but production refuses to boot the mail servers like that
#     unless SMTP_CLAMAV_OPTIONAL=1 - see Runtime.require_virus_scanner!).
# Anything not clean is filed into the account's Quarantine mailbox for
# review instead of INBOX, deduped by Message-ID because a retrying sender
# re-sends the same message for days. Virus-clean mail that rspamd calls
# spam is filed into Junk instead of INBOX - as is, when
# MAILROOM_DMARC_ENFORCE=enforce, mail that failed DMARC under the sender
# domain's own p=reject/p=quarantine policy (log-only by default).
#
# The account's own SenderRule (written by the user's Junk moves, or by
# hand) has the first word on virus-clean unauthenticated mail: a deny
# files the sender into Junk whatever rspamd scored, an allow delivers to
# INBOX past a spam score - but not past a DMARC failure, because a
# trusted From is exactly what a phisher forges.
#
# One more thing is compared before any of that: the From domain the edge
# evaluated (SenderAuth::FromHeader, the DMARC subject) against the From
# address this mailroom stores and shows (the Mail gem's reading). The two
# parsers agree on every well-formed header; where they do not, the edge
# judged one domain and the reader sees another, and no verdict about the
# first says anything about the second. Such a message is recorded as
# dmarc=fail (see from_mismatch?).
module MailOnRails
  class MailroomMailbox < ActionMailbox::Base
    # Raised out of process when no recipient got a copy: Action Mailbox
    # then records the InboundEmail as failed (and keeps the source for a
    # look). It is a StandardError on purpose - the original failure may
    # not be one (a SystemStackError out of the Mail gem), and only a
    # StandardError reaches Action Mailbox's status tracking; anything else
    # would strand the row in "processing" forever, blob and all.
    class DeliveryFailed < StandardError; end

    def process
      return unless sealed_or_permitted?

      verdict = scan_verdict
      # uniq: several recipient addresses (an account plus its aliases) can
      # resolve to the same account - it still gets exactly one copy.
      accounts = recipients.filter_map { |recipient| resolve_account(recipient.strip.downcase) }.uniq
      failures = {}
      accounts.each do |account|
        # A full account loses only its own copy - the message was already
        # accepted at the SMTP edge, so there is no rejecting it now, and
        # co-recipients must still get theirs.
        if verdict && verdict[:status] != "clean"
          quarantine(account, verdict)
        else
          dest = filing_destination(account)
          message = EmailMessage.deliver_raw(dest, inbound_email.source,
                                             authenticated_as: authenticated_as, auth_results: auth_results,
                                             scan_status: verdict&.dig(:status), **spam_attributes)
          sweep_stale_unscanned(account)
          Rails.logger.info "[mail_on_rails] delivered inbound message to #{account.email} #{dest.name}"
          bimi_refresh(message)
          # Vacation auto-reply, only for mail that earned the INBOX: junk
          # and quarantine never get one (answering spam confirms a live
          # address). VacationResponder carries the loop protections.
          vacation_reply(account) if dest.inbox?
          # Mail to a domain's dmarc@ / tls-rpt@ ingestion account carries
          # aggregate reports - parse them only after a real clamav scan
          # came back clean (on this branch a present verdict IS clean).
          # Quarantined, spam-filed and unscanned mail is never parsed:
          # with scanning disabled the report just stays in the mailbox.
          if dest.inbox? && (ingest_job = Domain.ingestion_job_for(account.email))
            if message.mime_too_complex?
              # The ingest job walks the attachments itself; a structure
              # past MimeLimits is never walked, in any process.
              Rails.logger.warn "[mail_on_rails] report for #{account.email} left unparsed (MIME structure too complex)"
            elsif verdict
              ingest_job.perform_later(message)
            else
              Rails.logger.warn "[mail_on_rails] report for #{account.email} left unparsed (virus scanning disabled)"
            end
          end
        end
      rescue EmailMessage::OverQuota => e
        Rails.logger.warn "[mail_on_rails] inbound message dropped for #{account.email}: #{e.message}"
      rescue *EmailMessage::PARSE_ERRORS => e
        # Any other failure is this recipient's alone: the co-recipients
        # still get their copies, and the failure is logged in full - never
        # swallowed - before the verdict below.
        failures[account.email] = e
        Rails.logger.error "[mail_on_rails] inbound email ##{inbound_email.id} failed for #{account.email}: " \
                           "#{e.class}: #{e.message.to_s[0, 500]}\n  #{Array(e.backtrace).first(8).join("\n  ")}"
      end

      # Partial success is still a delivery (the failures are logged
      # above); nothing delivered at all is an honest failure.
      return if failures.empty? || failures.size < accounts.size

      raise DeliveryFailed, "no recipient received inbound email ##{inbound_email.id}: " +
                            failures.map { |email, e| "#{email} (#{e.class}: #{e.message.to_s[0, 200]})" }.join("; ")
    end

    private

    # The trusted routing/auth headers are only believable with a valid
    # IngressSeal from the SMTP edge. An unsealed message reached this
    # mailroom by some route other than the edge (which should not exist -
    # the HTTP ingress is pinned 404) and its headers are unauthenticated.
    # When MAILROOM_REQUIRE_SEAL is on (the default) it is dropped (never
    # bounced - backscatter to a spoofable envelope sender helps no one);
    # the MAILROOM_REQUIRE_SEAL=0 opt-out processes it with a warning, for
    # the soak window of a sealing rollout only.
    def sealed_or_permitted?
      # max_age comes from the mailroom_seal_max_age setting so a backlog
      # incident is answered by raising the window, not by turning the
      # seal requirement off.
      return true if MailOnRails::IngressSeal.verify(inbound_email.source,
                                                     max_age: MailOnRails::Settings[:mailroom_seal_max_age])

      if MailOnRails::Settings[:mailroom_require_seal]
        Rails.logger.error "[mail_on_rails] dropping unsealed inbound email ##{inbound_email.id}: " \
                           "trusted headers are unauthenticated (MAILROOM_REQUIRE_SEAL is on)"
        false
      else
        Rails.logger.warn "[mail_on_rails] processing UNSEALED inbound email ##{inbound_email.id}: " \
                          "trusted headers are unauthenticated (MAILROOM_REQUIRE_SEAL=0 is set - " \
                          "remove the opt-out once the sealing deploy has soaked)"
        true
      end
    end

    # The auto-reply must never cost the sender their mail: a responder
    # bug is logged, not raised (raising would fail the routing job and
    # re-deliver the message).
    def vacation_reply(account)
      VacationResponder.deliver_if_due(account, mail, return_path: return_path,
                                                      return_path_authentic: return_path_authentic?)
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] vacation responder failed for #{account.email}: #{e.class}: #{e.message}"
    end

    # Whether anything vouches for the envelope sender - the address an
    # auto-reply would go to. MAIL FROM is whatever the client typed: mail
    # with a third party's address there and a DMARC-passing From of the
    # sender's own used to get that third party a DKIM-signed reply from
    # the hosted domain. True for SPF pass (SPF is a statement about
    # exactly this address's domain and the connecting host); for DMARC
    # pass when the envelope domain is aligned with the From domain the
    # pass was about (same organizational domain, and the From is the one
    # the edge evaluated); and for a local login whose envelope sender is
    # one of that account's own addresses. No verdict - rspamd off or
    # unreachable - is no reply.
    def return_path_authentic?
      return @return_path_authentic if defined?(@return_path_authentic)

      @return_path_authentic =
        if authenticated_as
          submitter = EmailAccount.for_address(authenticated_as.downcase)
          submitter.present? && EmailAccount.for_address(return_path.to_s.downcase) == submitter
        else
          analysis = sender_analysis
          analysis&.spf == "pass" || (analysis&.dmarc == "pass" && !from_mismatch? && return_path_aligned?)
        end
    end

    # DMARC's relaxed alignment between the envelope sender and the stored
    # From: the same organizational domain.
    def return_path_aligned?
      envelope = comparable_domain(return_path.to_s.rpartition("@").last)
      visible = comparable_domain(from_address.to_s.rpartition("@").last)
      return false if envelope.empty? || visible.empty?

      MailOnRails::SenderAuth::Dmarc.org_domain(envelope) == MailOnRails::SenderAuth::Dmarc.org_domain(visible)
    end

    # The sender domain's BIMI indicator is evaluated because mail from it
    # arrived - here, once per message - and never because someone opened
    # a message: the evaluation queries DNS and fetches a logo the sender
    # hosts, so doing it at view time (as the webmail used to) told the
    # sender when their mail was read. BimiIndicator applies the gates
    # (BIMI on, this message passed DMARC) and the once-a-day freshness.
    # Decoration only: a failure here must never cost the delivery.
    def bimi_refresh(message)
      return if @bimi_refresh_queued

      @bimi_refresh_queued = true
      BimiIndicator.refresh_later_for(message)
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] BIMI refresh not queued: #{e.class}: #{e.message}"
    end

    # A recipient address is, in this order: an account's own address, one
    # of its exact aliases (the two sets are kept disjoint by model
    # validations), a signed VERP bounce+ sub-address (delivering into the
    # domain's bounce@ account, whose address then routes IngestBounceJob),
    # or the oldest pattern alias matching it. Patterns come last so a
    # catch-all can never shadow a system address or a VERP return path.
    def resolve_account(address)
      EmailAccount.find_by(email: address) || EmailAlias.exact.find_by(email: address)&.email_account ||
        verp_account(address) || EmailAlias.account_for_pattern(address)
    end

    def verp_account(address)
      local, _, domain = address.partition("@")
      return nil unless local.start_with?("#{Domain::BOUNCE_LOCAL_PART}+") && VerpAddress.valid?(address)

      EmailAccount.find_by(email: "#{Domain::BOUNCE_LOCAL_PART}@#{domain}")
    end

    def recipients
      header_values("X-Original-To").map(&:to_s).map(&:strip).reject(&:empty?).uniq
    end

    # Read from the authoritative header stamped by the SMTP edge (any
    # forged copy in the submitted DATA was stripped there, and
    # edge_headers reads the edge's own lines only). "no" / absent means
    # the sender did not authenticate.
    def authenticated_as
      value = header_values("X-MailOnRails-Authenticated").first.to_s.strip
      value.presence unless value.casecmp?("no")
    end

    # SPF/DKIM/DMARC verdicts as an Authentication-Results string, computed by
    # the app via rspamd from the edge-stamped connection facts. Any inbound
    # X-MailOnRails-Auth-Results header is ignored - the edge never stamps one,
    # so it could only be forged. Nil for authenticated submissions (the sender
    # is already trusted) and when rspamd is off or unreachable.
    #
    # A From mismatch (from_mismatch?) overrides whatever was computed for
    # DMARC: the stored string then reads dmarc=fail with the reason, so
    # everything that asks the stored message - the verified badge
    # (EmailMessage#sender_verified?), BIMI, the report-reporter gate -
    # sees the failure without knowing about the comparison. It is
    # recorded even with rspamd off: the mismatch is this mailroom's own
    # finding, not rspamd's.
    def auth_results
      results = sender_analysis&.auth_results
      return results unless from_mismatch?

      verdicts = results.to_s.split(";").map(&:strip).reject { |part| part.empty? || part.match?(/\Admarc=/i) }
      verdicts.unshift(MailOnRails::RspamdAnalyzer.authserv_id) if verdicts.empty?
      (verdicts << EmailMessage::FROM_MISMATCH_VERDICT).join("; ")
    end

    # INBOX or Junk for virus-clean mail. The account's sender rule comes
    # first: deny files into Junk regardless of the score; allow delivers to
    # INBOX past a spam score, unless the message failed DMARC (an
    # allowlisted From is what a phisher forges - authentication keeps the
    # last word; a p=reject/p=quarantine failure reads dmarc=fail too, so
    # the policy filing below is never bypassed). Without a rule: rspamd
    # says spam, or the sender domain's own DMARC policy asks for
    # rejection/quarantine and enforcement is on - Junk, not INBOX.
    def filing_destination(account)
      case sender_rule(account)
      when :deny
        Rails.logger.info "[mail_on_rails] sender rule: deny #{from_address} for #{account.email}, filing into Junk"
        return account.junk_mailbox
      when :allow
        if from_mismatch?
          Rails.logger.warn "[mail_on_rails] sender rule: allow #{from_address} for #{account.email} " \
                            "ignored - the From header reads differently to the edge's DMARC check"
        elsif sender_analysis&.dmarc == "fail"
          Rails.logger.warn "[mail_on_rails] sender rule: allow #{from_address} for #{account.email} " \
                            "ignored - message failed DMARC"
        else
          Rails.logger.info "[mail_on_rails] sender rule: allow #{from_address} for #{account.email}, delivering to INBOX"
          return account.inbox
        end
      end

      sender_analysis&.spam? || dmarc_policy_junk? ? account.junk_mailbox : account.inbox
    end

    # Rules only judge unauthenticated mail, like every other verdict here:
    # an authenticated local submitter is already trusted.
    def sender_rule(account)
      return if authenticated_as

      SenderRule.verdict_for(account, from_address)
    end

    # The visible From (what the user sees and what their Junk moves
    # recorded), not the envelope sender. A malformed header reads as none -
    # the same reading EmailMessage stores, so the rule lookup here and the
    # rule the Junk move writes agree on the address.
    def from_address
      return @from_address if defined?(@from_address)

      @from_address = EmailMessage.address_list(EmailMessage.header_field(mail, :from)).first
    end

    # The second lock on the From header (audit 2026-12-22 M1). The edge's
    # DMARC check and its single-From gate read the header with
    # SenderAuth::FromHeader; the address stored, listed, shown and matched
    # against sender rules is the Mail gem's reading, which also strips
    # comments inside an angle-addr and decodes RFC 2047 words inside an
    # addr-spec. "CEO <ceo@=?utf-8?q?bank.test?=>" was a junk domain with
    # no DMARC record to the first and ceo@bank.test to the second. True
    # when the edge's reading yields no domain at all, or one that is not
    # the stored address's domain: the message is then treated as
    # DMARC-failed for the allow rule, the verified state and BIMI (the
    # address is still stored - the reader should see what was claimed,
    # under an "unverified" badge that says why). Never for an
    # authenticated submission: there the edge matched the From against
    # the login instead (the MSA alignment check), and no DMARC applies.
    # Memoized - it is asked per recipient.
    def from_mismatch?
      return @from_mismatch if defined?(@from_mismatch)

      @from_mismatch = authenticated_as.nil? && begin
        evaluated = edge_from_domain
        evaluated.nil? || comparable_domain(evaluated) != comparable_domain(from_address.to_s.rpartition("@").last)
      end
    end

    # The domain the edge's DMARC evaluation was about, nil when it had
    # none (no From, several, or one FromHeader will not read). The stamp
    # block on top of the source holds no From line, so this is the same
    # reading the edge made of the DATA it received.
    def edge_from_domain
      MailOnRails::SenderAuth::FromHeader.domain(inbound_email.source)
    rescue StandardError
      nil
    end

    # Case, a trailing root dot and the U-label/A-label spelling of an
    # internationalized name are the same domain to both parsers.
    def comparable_domain(domain)
      text = domain.to_s.dup.force_encoding(Encoding::UTF_8).scrub.strip.downcase.delete_suffix(".")
      MailOnRails::Idn.to_ascii(text).downcase
    end

    # The rspamd analysis for an inbound message - the single gate for every
    # rspamd-derived value (the sender-auth string and the spam verdict).
    # Skipped only for an authenticated local submitter (already trusted), so
    # rspamd never runs on that path. Memoized downstream via rspamd_analysis.
    def sender_analysis
      return if authenticated_as

      rspamd_analysis
    end

    # rspamd's spam verdict as EmailMessage columns, gated the same way as
    # sender-auth. Splatted into deliver_raw on both delivery paths.
    def spam_attributes
      { spam_score: sender_analysis&.score, spam_threshold: sender_analysis&.required_score,
        spam_action: sender_analysis&.action }
    end

    # Runs rspamd once per message (memoized - auth_results is read per
    # recipient) with the connection facts the edge forwarded. A verdict rspamd
    # can't produce (disabled or unreachable) leaves sender-auth blank rather
    # than holding up delivery; the spam action is logged for visibility.
    def rspamd_analysis
      return @rspamd_analysis if defined?(@rspamd_analysis)

      @rspamd_analysis =
        if MailOnRails::RspamdAnalyzer.enabled?
          result = MailOnRails::RspamdAnalyzer.analyze(
            inbound_email.source, ip: client_ip, helo: helo, mail_from: return_path, rcpt: recipients.first
          )
          if result.unavailable?
            Rails.logger.warn "[mail_on_rails] rspamd unavailable; delivering #{return_path} without sender-auth verdicts"
          else
            Rails.logger.info "[mail_on_rails] rspamd action=#{result.action} score=#{result.score} for #{return_path}"
          end
          result
        end
    end

    # App-layer DMARC enforcement, the second look after the SMTP edge's
    # SMTP_DMARC_ENFORCE (which can 550 a p=reject failure outright at DATA
    # time, before the message is ever accepted). rspamd sets dmarc_policy
    # only when the message failed DMARC under a published p=reject or
    # p=quarantine - a p=none failure carries no policy - so acting on it
    # always honors what the domain owner asked for. Post-acceptance there
    # is no rejecting without backscatter (the envelope sender of DMARC-fail
    # mail is exactly the address not to bounce to), so "enforce" files into
    # Junk for review. The default is log-only: watch the would-be filings
    # against real traffic before flipping it on. Memoized so multi-recipient
    # messages log once.
    def dmarc_policy_junk?
      return @dmarc_policy_junk if defined?(@dmarc_policy_junk)

      @dmarc_policy_junk = begin
        policy = sender_analysis&.dmarc_policy
        mode = MailOnRails::Settings[:mailroom_dmarc_enforce].to_s.strip.downcase
        if policy.nil? || %w[0 off].include?(mode)
          false
        elsif %w[1 enforce].include?(mode)
          Rails.logger.warn "[mail_on_rails] DMARC p=#{policy} failure from #{return_path}: filing into Junk"
          true
        else
          Rails.logger.warn "[mail_on_rails] DMARC p=#{policy} failure from #{return_path}: " \
                            "would file into Junk (MAILROOM_DMARC_ENFORCE=log)"
          false
        end
      end
    end

    def client_ip
      header_values("X-MailOnRails-Client-Ip").first.to_s.strip.presence
    end

    def helo
      header_values("X-MailOnRails-Helo").first.to_s.strip.presence
    end

    def return_path
      header_values("Return-Path").first.to_s.strip.delete("<>").presence
    end

    # The app's own clamav verdict; nil when scanning is disabled. An inbound
    # X-MailOnRails-Scan / -Virus header is never trusted (the edge doesn't
    # produce one), so every inbound message is scanned here.
    def scan_verdict
      return unless MailOnRails::ClamavScanner.enabled?

      result = MailOnRails::ClamavScanner.scan(inbound_email.source)
      # :unavailable degrades to a quarantined "unscanned" copy rather than
      # raising: a retrying routing job would delay every recipient, and the
      # flagged row keeps the message reviewable either way.
      { status: result.infected? ? "infected" : (result.clean? ? "clean" : "unscanned"),
        virus: result.virus }
    end

    def quarantine(account, verdict)
      mid = stored_message_id
      mailbox = account.quarantine_mailbox
      if mid && mailbox.email_messages.exists?(message_id: mid)
        Rails.logger.info "[mail_on_rails] skipped duplicate quarantine copy for #{account.email} (#{mid})"
        return
      end

      EmailMessage.deliver_raw(mailbox, inbound_email.source,
                               authenticated_as: authenticated_as, auth_results: auth_results,
                               scan_status: verdict[:status], virus_name: verdict[:virus], **spam_attributes)
      Rails.logger.warn "[mail_on_rails] quarantined #{verdict[:status]} message for #{account.email}" \
                        "#{" (#{verdict[:virus]})" if verdict[:virus]}"
    end

    # The Message-ID as deliver_raw stores it (EmailMessage.message_id_text),
    # so the dedupe and sweep lookups compare like with like - and never
    # hand the database a control byte the column could not hold.
    def stored_message_id
      EmailMessage.message_id_text(EmailMessage.header_field(mail, :message_id))
    end

    # A clean delivery supersedes review copies of the same message left
    # behind by 451 tempfails (clamd was down, the sender retried, the
    # retry scanned clean). Never touches "infected" rows.
    def sweep_stale_unscanned(account)
      mid = stored_message_id
      return unless mid

      mailbox = account.find_mailbox(Mailbox::QUARANTINE)
      return unless mailbox

      # "clean" is included because RescanUnscannedMessagesJob may have
      # upgraded the stale copy's verdict before the sender's 451-retry
      # landed; a superseded review copy is swept either way. "infected"
      # copies are never touched - that verdict must not be discarded.
      # destroy_all, not delete_all: each copy's bytes must come off the
      # account's used_bytes (and leave its tombstone) like any other
      # removed message. There are a handful at most - one per 451 retry.
      swept = mailbox.email_messages.where(message_id: mid, scan_status: %w[unscanned clean]).destroy_all.size
      Rails.logger.info "[mail_on_rails] swept #{swept} stale quarantine copies for #{account.email}" if swept.positive?
    end

    # The trusted headers come from MailOnRails::EdgeHeaders - the block
    # the edge wrote at the top of the source - never from the Mail gem's
    # reading of these names (see there for why). A class method so
    # callers holding a stored message read them the same way.
    def self.edge_headers(source)
      MailOnRails::EdgeHeaders.read(source)
    end

    def header_values(name)
      @edge_headers ||= self.class.edge_headers(inbound_email.source)
      @edge_headers[name.downcase]
    end
  end
end
