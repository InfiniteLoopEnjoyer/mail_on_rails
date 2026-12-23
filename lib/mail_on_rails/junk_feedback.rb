# frozen_string_literal: true

module MailOnRails
  # What a user's filing decision teaches the server. A message filed
  # into Junk - over IMAP from any client, with the web UI's "Mark as
  # spam", or by importing straight into the folder - says "this sender
  # is spam"; one rescued out of Junk into anywhere but Trash says the
  # opposite (Junk -> Trash is just deleting spam). Each signal does two
  # things:
  #
  #   * upserts the account's SenderRule for the message's From address
  #     (deny / allow), which the mailroom applies from the next delivery
  #     on - and flips back on the opposite move, so a mistaken filing is
  #     undone by moving the message back;
  #   * enqueues LearnSpamJob, which trains rspamd's Bayes classifier
  #     (learning the other class unlearns the first, so that is undone
  #     the same way) - but only for a message the mailroom filed
  #     (EmailMessage#arrived_through_mailroom?), and at most
  #     MAX_LEARNS_PER_DAY times per account per day. The classifier is
  #     shared by every account: bytes a client uploaded itself (IMAP
  #     APPEND, an .eml import) are that client's to arrange, and one
  #     mailbox password must not be able to teach it anything it likes,
  #     or without limit. The sender rule is the account's own and is
  #     written either way.
  #
  # Only the exact "Junk" folder counts, in either direction: a Junk
  # sub-folder is somewhere the user files things, not a verdict (so
  # Junk -> Junk/2025 is silent, and so is Junk/2025 -> INBOX). The
  # mailroom's own filing into Junk never comes through here - rspamd
  # must not learn from itself. Nor does anything filed in a canary
  # (honeypot) account: whoever is in there guessed a decoy's password,
  # and their filing must not write sender rules or train the classifier
  # every real account's mail is scored by.
  #
  # Never raises: callers are the IMAP MOVE/COPY/APPEND handlers and a
  # failure here must not turn a successful move into a NO.
  module JunkFeedback
    # Bayes learns one account may cause per UTC day. A person files a
    # handful of messages a day and a few dozen when clearing a backlog;
    # rspamd's classifier only starts scoring after 200 learns per class,
    # so 100 a day keeps real feedback flowing while a stolen password
    # needs days, not one session, to move the shared classifier at all.
    MAX_LEARNS_PER_DAY = 100

    module_function

    # `message` is the row in the destination mailbox (`to`); `from` is
    # the mailbox it left, nil for APPEND/import. Returns "spam", "ham"
    # or nil (no signal).
    def filed(message, from:, to:, source:)
      klass = classify(from, to)
      return unless klass
      return if to.email_account.honeypot?

      record_rule(to.email_account, message.from_address, klass == "spam" ? "deny" : "allow", source)
      enqueue_learn(message, klass) if learnable?(message)
      klass
    rescue StandardError => e
      MailOnRails.logger.error "[mail_on_rails] junk feedback failed for message #{message&.id}: #{e.class}: #{e.message}"
      nil
    end

    def classify(from, to)
      if to.junk?
        "spam" unless from && junk_like?(from)
      elsif from&.junk? && !junk_like?(to) && !to.trash?
        "ham"
      end
    end

    # Junk itself or anything filed beneath it.
    def junk_like?(mailbox)
      mailbox.junk? || mailbox.name.start_with?("#{Mailbox::JUNK}/")
    end

    # No rule without a From, and none on the account's own addresses: a
    # deny on yourself would junk your own forwards, and DMARC already
    # answers self-spoofing.
    def record_rule(account, from_address, verdict, source)
      address = SenderRule.normalize_value_for(:address, from_address)
      return if address.blank? || !address.match?(SenderRule::ADDRESS)
      return if address == account.email || account.email_aliases.exact.exists?(email: address)

      SenderRule.record!(account, address, verdict, source: source)
    end

    # Only mail the mailroom filed trains the classifier, and only while
    # the account has learns left today (the slot is claimed here, so a
    # job's retries cost nothing more).
    def learnable?(message)
      message.arrived_through_mailroom? && claim_learn_slot(message.mailbox.email_account_id)
    end

    # Counts one learn against the account's day, atomically; false once
    # MAX_LEARNS_PER_DAY are used. The counter is a row in the send-quota
    # table (the gem's durable, cross-process counter store) under a key
    # no address can spell, one row per account per UTC day. The row is
    # stamped with the day's *end*: SendQuotaSlot.prune! sweeps by age of
    # window_start against the (much shorter) send-quota window, and a row
    # stamped with the day's start would be swept, and the count with it,
    # an hour into the day. The savepoint keeps a lost insert race from
    # poisoning a caller's transaction on PostgreSQL.
    def claim_learn_slot(account_id, now: Time.current)
      day_end = now.utc.beginning_of_day + 1.day
      row = SendQuotaSlot.transaction(requires_new: true) do
        SendQuotaSlot.find_or_create_by!(account_key: "bayes-learn:#{account_id}", window_start: day_end) { |r| r.used = 0 }
      end
      SendQuotaSlot.where(id: row.id).where(used: ...MAX_LEARNS_PER_DAY).update_all("used = used + 1") == 1
    rescue ActiveRecord::RecordNotUnique
      retry
    end

    # The IMAP backend moves inside a transaction; the job must not be
    # visible to a worker before the row it names is.
    def enqueue_learn(message, klass)
      args = [ message.id, message.email_object_id, message.mailbox.email_account_id, klass ]
      ActiveRecord.after_all_transactions_commit { LearnSpamJob.perform_later(*args) }
    end
  end
end
