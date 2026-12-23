require "mail_on_rails/clamav_scanner"

# Runs on a recurring schedule (config/recurring.yml) and drains the
# outbound queue. Each row is claimed (pending -> delivering) before the
# network attempt so an overlapping run can't double-send.
#
# Notifications honor the sender's RFC 3461 requests, recorded on the row
# at submission time (all default-safe when absent): permanent failure
# returns an RFC 3464 failure DSN unless NOTIFY excluded FAILURE; a
# message queued past smtp_delay_warning_seconds gets one delayed DSN;
# NOTIFY=SUCCESS gets a delivered/relayed DSN unless the next hop took
# the DSN request over. Every DSN is delivered locally to the author
# (INBOX, or Quarantine on a virus hit) - senders are always local
# accounts, so none of this can backscatter.
module MailOnRails
  class DeliverSmtpOutboundJob < BaseJob
    # Delivery is the one job that talks to hosts of a stranger's choosing
    # for minutes at a time, so it is kept away from the threads that
    # route inbound mail and prune tables, twice over:
    #
    #   - its own queue, which the host app serves with a worker of one
    #     thread (config/queue.yml). Whatever a destination manages to do
    #     to a run, one thread is all it can ever hold;
    #   - where the queue backend is Solid Queue, one run at a time, with
    #     the schedule's next enqueue discarded while a run is going. A
    #     long run would otherwise leave a backlog of runs that then fire
    #     back to back, which is exactly the burst per-destination pacing
    #     exists to prevent. The lock lapses with the stuck threshold, so
    #     a run that died without releasing it holds delivery up for
    #     about that long, not for good.
    queue_as :outbound
    if respond_to?(:limits_concurrency)
      limits_concurrency to: 1, key: "smtp_outbound", duration: SmtpOutboundMessage::STUCK_AFTER, on_conflict: :discard
    end

    BATCH = 50

    # Per-destination pacing (smtp_outbound_domain_batch): large ISPs
    # rate-limit by source IP, so a burst to one domain is spread across
    # runs - at most N attempts per destination domain per run, and a
    # transient failure parks the domain's remaining messages until the
    # next run instead of hammering a server that just said "slow down".
    # Skipped rows are never claimed, so they cost nothing and stay due.
    #
    # One message's trouble is that message's alone: whatever its
    # delivery raises is recorded against it (deliver) and the run goes
    # on. The destination's DNS, its server's replies and the message
    # itself are all somebody else's input, and an exception that ended
    # the run would let any of them hold up every message queued behind.
    def perform
      reclaim_stuck

      domain_batch = MailOnRails::Settings[:smtp_outbound_domain_batch].to_i
      attempted = Hash.new(0)
      deferred_domains = Set.new

      SmtpOutboundMessage.due.limit(BATCH).each do |message|
        domain = message.domain
        if domain_batch.positive? && (deferred_domains.include?(domain) || attempted[domain] >= domain_batch)
          next
        end
        next unless claim(message)

        attempted[domain] += 1
        deferred_domains << domain if deliver(message) == :deferred
      rescue StandardError => e
        # deliver accounts for every failure it can; what arrives here
        # is the accounting itself failing. The row stays :delivering
        # until the stuck sweep returns it to the queue.
        report_unexpected(message, e)
      end
    end

    private

    # A row still :delivering after SmtpOutboundMessage::STUCK_AFTER
    # belongs to a run that died or hung. Handing it back untouched let a
    # destination that hangs its sessions be claimed again by every later
    # run, with attempts never moving and no bounce ever sent - so the
    # lost attempt is charged like any other transient failure: backoff,
    # and failure with a bounce once the attempts are spent. The touch
    # makes the reclaim exclusive when two runs sweep at once.
    def reclaim_stuck
      SmtpOutboundMessage.stuck.order(:id).each do |message|
        next unless SmtpOutboundMessage.stuck.where(id: message.id).update_all(updated_at: Time.current) == 1

        transient_failure(message, "delivery attempt did not finish within " \
                                   "#{SmtpOutboundMessage::STUCK_AFTER.inspect}; the attempt is counted as failed")
      rescue StandardError => e
        report_unexpected(message, e)
      end
    end

    def claim(message)
      claimed = SmtpOutboundMessage.where(id: message.id, status: :pending)
                                   .update_all(status: :delivering, updated_at: Time.current) == 1
      # update_all bypasses the instance, which still thinks it's :pending -
      # and dirty tracking then treats the deferral path's
      # update!(status: :pending) as a no-change no-op (it matches the value
      # loaded from the DB), leaving the row :delivering until the stuck
      # reclaim instead of honoring next_attempt_at. Reload so the instance
      # sees what the claim wrote; assigning the attribute is not enough.
      message.reload if claimed
      claimed
    end

    # Returns :delivered, :failed, or :deferred (a transient failure that
    # will retry) - perform uses :deferred to park the destination domain
    # for the rest of the run.
    def deliver(message)
      # Suppression: the recipient reported our mail as spam through a
      # feedback loop (global - see IngestFblReportJob) or unsubscribed
      # from this sender's list mail (sender-scoped - RFC 8058 one-click
      # or the mailto: fallback). Failed permanently without a network
      # attempt - the bounce tells the local sender why; an operator
      # lifts a suppression by deleting the SuppressedRecipient row.
      if SuppressedRecipient.suppressed?(message.recipient, sender: message.mail_from)
        error = "delivery suppressed: <#{message.recipient}> unsubscribed from this sender's mail or " \
                "reported it as spam (feedback-loop complaint); contact the server operator to lift the suppression"
        Rails.logger.warn "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> suppressed (FBL complaint)"
        bounce(message, error) if message.record_failure!(error, permanent: true) == :failed
        return :failed
      end

      outcome = OutboundDeliverer.deliver(message)
      message.record_success!
      Rails.logger.info "[mail_on_rails] outbound #{message.id} delivered to <#{message.recipient}>"
      # :propagated_dsn means the next hop advertised DSN and now owns the
      # request; reporting "relayed" as well would double-notify.
      if message.wants_success_dsn? && outcome != :propagated_dsn
        deliver_dsn(message) { DeliveryStatusNotification.success(message: message) }
      end
      :delivered
    rescue OutboundDeliverer::PermanentError => e
      error = SmtpOutboundMessage.clean_error(e.message)
      Rails.logger.warn "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> permanently failed: #{error}"
      if message.record_failure!(error, permanent: true) == :failed
        suppress_report_recipient(message, error)
        bounce(message, error)
      end
      :failed
    rescue OutboundDeliverer::TransientError => e
      transient_failure(message, e.message)
    rescue StandardError => e
      # Not a delivery outcome but a fault on the way to one. It is
      # charged to the message as a transient failure - retried, and
      # bounced when the attempts run out, as any other would be -
      # instead of being re-raised past the rest of the batch.
      report_unexpected(message, e)
      transient_failure(message, "#{e.class}: #{e.message}")
    end

    # A failure worth retrying: deferred with backoff, or - once the
    # attempts are spent - failed for good and bounced. The error is
    # mostly a remote server's words: it is cut and cleaned once here
    # (SmtpOutboundMessage.clean_error) for the log, the row and the DSN.
    def transient_failure(message, error)
      error = SmtpOutboundMessage.clean_error(error)
      if message.record_failure!(error, permanent: false) == :failed
        Rails.logger.warn "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> giving up after #{message.attempts} attempts: #{error}"
        suppress_report_recipient(message, error)
        bounce(message, error)
        :failed
      else
        Rails.logger.info "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> deferred, will retry: #{error}"
        delay_warning(message, error)
        :deferred
      end
    end

    # The job no longer fails on these, so the log line and the error
    # reporter are where an operator finds them.
    def report_unexpected(message, error)
      Rails.logger.error "[mail_on_rails] outbound #{message.id} to <#{message.recipient}> raised " \
                         "#{error.class}: #{SmtpOutboundMessage.clean_error(error.message)} (#{error.backtrace&.first})"
      Rails.error.report(error, handled: true, context: { outbound_message_id: message.id }) if Rails.respond_to?(:error)
    end

    # A DMARC/TLS-RPT report the remote side refused (a synchronous 5xx,
    # or a host that never took it before retries ran out) marks its rua
    # address the way an asynchronous VERP bounce would (IngestBounceJob),
    # so the report jobs skip it for their cooldown instead of queueing
    # the same failure every night. Reporter is the host named at the
    # front of the deliverer's error, when there is one.
    def suppress_report_recipient(message, error)
      return unless message.aggregate_report?

      SuppressedRecipient.record_bounce!(message.recipient, sender: message.mail_from,
                                         reporter: error.to_s[/\A([^\s:]+):/, 1] || "outbound")
      Rails.logger.warn "[mail_on_rails] report address <#{message.recipient}> suppressed for " \
                        "<#{message.mail_from}> until the report cooldown lapses"
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] report bounce suppression for outbound #{message.id} failed: #{e.class}: #{e.message}"
    end

    # An RFC 3464 failure DSN into the local sender's INBOX, unless the
    # sender's NOTIFY excluded FAILURE (or said NEVER).
    def bounce(message, error)
      return unless message.wants_failure_dsn?

      deliver_dsn(message) { DeliveryStatusNotification.failure(message: message, error: error) }
    end

    # One delayed-delivery DSN per message, once it has been queued past
    # the smtp_delay_warning_seconds threshold (0 disables).
    def delay_warning(message, error)
      threshold = MailOnRails::Settings[:smtp_delay_warning_seconds].to_i
      return if threshold.zero? || message.delay_notified_at.present? || !message.wants_delay_dsn?
      return if message.created_at.nil? || Time.current - message.created_at < threshold

      deliver_dsn(message) { DeliveryStatusNotification.delayed(message: message, error: error) }
      message.update!(delay_notified_at: Time.current)
    end

    # DSNs are local mail to the author (never outbound, never bounceable);
    # generation failure must not take the queue run down.
    #
    # The notice never rode the wire, so no edge or mailroom looked at it -
    # it is stamped and scanned here instead. authenticated_as records the
    # mailer-daemon From as the verified local sender (the server built the
    # message itself; rspamd sender-auth is skipped exactly as it is for any
    # authenticated submitter - there are no connection facts to judge). The
    # clamav scan is real, though: a failure DSN can embed the full original
    # message (RET=FULL), and signatures move - a late verdict can catch what
    # submission-time scanning missed. Infected goes to Quarantine like any
    # inbound hit; a scanner outage fails open as "unscanned" (matching the
    # other authenticated writes) for RescanUnscannedMessagesJob to catch up.
    def deliver_dsn(message)
      # The envelope sender may be an alias of the authoring account
      # (send-as-alias); either way the DSN belongs in that account.
      address = message.mail_from.to_s.downcase
      account = EmailAccount.find_by(email: address) || EmailAlias.exact.find_by(email: address)&.email_account
      return unless account

      notice = yield
      raw = notice.to_s
      verdict = scan_verdict(raw)
      if verdict && verdict[:status] == "infected"
        EmailMessage.deliver_raw(account.quarantine_mailbox, raw, authenticated_as: notice.from&.first,
                                 scan_status: verdict[:status], virus_name: verdict[:virus])
        Rails.logger.warn "[mail_on_rails] quarantined infected DSN for #{account.email} (#{verdict[:virus]})"
      else
        EmailMessage.deliver_raw(account.inbox, raw, authenticated_as: notice.from&.first,
                                 scan_status: verdict&.dig(:status))
      end
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] DSN generation failed for outbound #{message.id}: #{e.class}: #{e.message}"
    end

    def scan_verdict(raw)
      return unless MailOnRails::ClamavScanner.enabled?

      result = MailOnRails::ClamavScanner.scan(raw)
      { status: result.infected? ? "infected" : (result.clean? ? "clean" : "unscanned"),
        virus: result.virus }
    end
  end
end
