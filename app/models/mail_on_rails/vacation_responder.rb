require "mail_on_rails/send_quota"

# Sends an account's vacation auto-reply for an inbound message, with the
# RFC 3834 loop protections that keep autoresponders from mailbombing
# each other:
#
#   - never answer bounces or the null sender (MAILER-DAEMON and friends);
#   - never answer anything itself auto-generated (Auto-Submitted,
#     X-Auto-Response-Suppress, Precedence: bulk/list/junk);
#   - never answer mailing-list traffic (List-* headers);
#   - never answer the account's own mail;
#   - one reply per correspondent per REPLY_WINDOW, not one per message;
#   - each reply consumes a slot of the account's outbound send quota, so
#     a vacationing account is bounded exactly like a sending one.
#
# The reply is addressed to the envelope return path (RFC 3834 section 4)
# - the one address the sending MTA had to be able to receive at - never
# to the freely forgeable Reply-To/From headers, so a stranger can't aim
# our DKIM-signed auto-replies at a third party. The envelope sender is
# just as forgeable until something checks it, so a reply goes out only
# when the caller vouches for it (return_path_authentic: the mailroom
# passes SPF's or DMARC's verdict), and it quotes at most SUBJECT_EXCERPT
# characters of the inbound Subject. It is sent with the null
# envelope sender, so the reply is itself unbounceable, and marked
# Auto-Submitted: auto-replied (so other compliant responders won't
# answer it back). It rides the normal outbound path: SmtpOutboundMessage
# for remote senders, direct INBOX delivery for local ones.
module MailOnRails
  module VacationResponder
    REPLY_WINDOW = 7.days

    # How much of the inbound Subject the default reply subject quotes.
    # The text is the sender's own and lands in a DKIM-signed message from
    # the hosted domain; 60 characters is enough to recognise which mail
    # is being answered ("Automatic reply: Lunch on Friday?") and too
    # little to carry a message of its own.
    SUBJECT_EXCERPT = 60

    module_function

    # +mail+ is the parsed inbound message, +return_path+ its envelope
    # sender (the mailroom knows it from the edge stamp), and
    # +return_path_authentic+ whether anything showed that sender to be
    # real: SPF passed for it, or DMARC passed with it aligned to the
    # From, or a local login submitted it. It has no default - an envelope
    # sender nobody checked is whatever the client typed after MAIL FROM,
    # and answering it mails a third party on a stranger's say-so. Returns
    # true when a reply went out.
    def deliver_if_due(account, mail, return_path:, return_path_authentic:, quota: MailOnRails::SendQuota.shared)
      return false unless account.vacation_active?
      return false if bounce?(return_path) || auto_generated?(mail) || list_traffic?(mail)

      recipient = return_path.to_s.strip.delete("<>")
      return false if own_address?(account, recipient)

      unless return_path_authentic
        Rails.logger.info "[mail_on_rails] vacation reply from #{account.email} skipped: " \
                          "the envelope sender was not authenticated"
        return false
      end

      # The free pre-check keeps repeat mail from a within-window
      # correspondent from burning quota slots; the atomic claim comes
      # after the quota so an exhausted quota doesn't suppress the
      # correspondent for the whole window without ever replying.
      claim_key = VacationReply.normalize(recipient)
      return false if VacationReply.replied_recently?(account, claim_key, window: REPLY_WINDOW)

      if quota && !quota.consume(account.email)
        Rails.logger.warn "[mail_on_rails] vacation reply from #{account.email} skipped: send quota exhausted"
        return false
      end
      return false unless VacationReply.claim(account, claim_key, window: REPLY_WINDOW)

      raw = build_reply(account, mail, recipient)
      if (inbox = local_inbox(recipient))
        EmailMessage.deliver_raw(inbox, raw, authenticated_as: account.email)
      else
        # Null envelope sender per RFC 3834: an undeliverable auto-reply
        # must vanish, not bounce back to the vacationing account.
        SmtpOutboundMessage.create!(mail_from: "", recipient: recipient,
                                    data: raw, next_attempt_at: Time.current)
      end
      Rails.logger.info "[mail_on_rails] vacation reply sent from #{account.email} to #{recipient}"
      true
    end

    # The null sender marks bounces and delivery reports (RFC 5321) - the
    # one class of mail an autoresponder must never answer. Daemon-style
    # local parts catch the MTAs that bounce with a real address.
    def bounce?(return_path)
      address = return_path.to_s.strip.delete("<>")
      address.empty? || address.split("@").first&.casecmp?("mailer-daemon") || address.split("@").first&.casecmp?("postmaster")
    end

    # Auto-Submitted: anything but "no" is itself an automatic message
    # (RFC 3834 section 2). Precedence bulk/list/junk is the older
    # convention; X-Auto-Response-Suppress is Exchange's.
    def auto_generated?(mail)
      auto_submitted = header(mail, "Auto-Submitted")
      return true if auto_submitted.present? && !auto_submitted.casecmp?("no")
      return true if header(mail, "Precedence").to_s.match?(/\A(bulk|list|junk)\z/i)

      header(mail, "X-Auto-Response-Suppress").to_s.match?(/\b(All|OOF)\b/i)
    end

    def list_traffic?(mail)
      %w[List-Id List-Post List-Unsubscribe].any? { |name| header(mail, name).present? }
    end

    def own_address?(account, address)
      normalized = address.to_s.strip.downcase
      account.email == normalized || account.email_aliases.exact.exists?(email: normalized) ||
        EmailAlias.account_for_pattern(normalized) == account
    end

    def local_inbox(recipient)
      EmailAccount.for_address(recipient.to_s.downcase)&.inbox
    end

    def build_reply(account, original, recipient)
      reply = Mail.new
      reply.from    = account.name.present? ? "#{account.name} <#{account.email}>" : account.email
      reply.to      = recipient
      # The inbound Subject is attacker-controlled text landing in an
      # outbound header: only a short excerpt of it is quoted, with every
      # control character gone (subject_excerpt), and CR/LF is stripped
      # from the result explicitly (the Mail gem usually encodes, but this
      # must not depend on it) - same rule as
      # Store::SmtpBackend#sanitize_header. The admin-entered
      # vacation_subject gets the same treatment for free.
      subject = account.vacation_subject.presence || "Automatic reply: #{subject_excerpt(original)}".strip
      reply.subject = subject.gsub(/[\r\n]/, " ")
      reply.date    = Time.current
      reply.body    = account.vacation_body.to_s
      # Thread the reply under the message it answers, and mark it as the
      # automatic answer it is so compliant responders stay quiet.
      if original.message_id.present?
        reply.in_reply_to = "<#{original.message_id}>"
        reply.references  = "<#{original.message_id}>"
      end
      reply.header["Auto-Submitted"] = "auto-replied"
      reply.header["X-Auto-Response-Suppress"] = "All"
      reply.to_s
    end

    # The first SUBJECT_EXCERPT characters of the inbound Subject as a
    # header can carry them (EmailMessage.header_text: valid UTF-8, line
    # breaks to spaces, no control characters), marked when cut.
    def subject_excerpt(original)
      text = EmailMessage.header_text(EmailMessage.header_field(original, :subject)).to_s.strip
      text.length > SUBJECT_EXCERPT ? "#{text[0, SUBJECT_EXCERPT].rstrip}..." : text
    end

    def header(mail, name)
      field = mail.header.fields.find { |f| f.name.casecmp?(name) }
      field&.value.to_s.strip.presence
    end
  end
end
