# One queued outbound delivery per remote recipient, created by the SMTP
# server (via the DB broker) when an authenticated submission addresses a
# non-local recipient. DeliverSmtpOutboundJob drains the queue.
module MailOnRails
  class SmtpOutboundMessage < Record
    # Minutes until the next retry, indexed by how many attempts have failed.
    # Every step is waited out: the first attempt, then one retry after
    # each, so a message is tried MAX_ATTEMPTS times over RETRY_HORIZON
    # (22 h 51 min of backoff, plus however long the attempts themselves
    # took) before it is bounced. The schedule, the attempt limit and the
    # delayed DSN's Will-Retry-Until all come from this one list: the
    # limit used to be the list's size, which failed the message on its
    # eighth attempt with the 12-hour step never used - after 10 h 51 min,
    # half of what the DSN had promised.
    BACKOFF_MINUTES = [ 1, 5, 15, 30, 60, 180, 360, 720 ].freeze
    MAX_ATTEMPTS = BACKOFF_MINUTES.size + 1
    RETRY_HORIZON = BACKOFF_MINUTES.sum.minutes

    # `delivering` claims a row so overlapping job runs can't double-send.
    enum :status, { pending: 0, sent: 1, failed: 2, delivering: 3 }

    # The envelope goes onto the wire as MAIL FROM:<...> / RCPT TO:<...>:
    # CR, LF, NUL or whitespace inside an address would let a stored row
    # inject commands into the outbound session, whatever path queued it.
    # The SMTP edge already refuses these at RCPT time (501); this holds
    # the same line for the mailroom, the report jobs and the composer.
    # mail_from may be empty - the null return path of bounces and
    # auto-replies (RFC 3834).
    ENVELOPE_FORBIDDEN = /[\r\n\0\s]/
    validates :recipient, presence: true, format: { without: ENVELOPE_FORBIDDEN }
    validates :mail_from, format: { without: ENVELOPE_FORBIDDEN }, allow_blank: true

    scope :due, -> { pending.where(next_attempt_at: ..Time.current).order(:id) }
    # A run that died or hung mid-delivery leaves its row delivering
    # forever; DeliverSmtpOutboundJob reclaims it, charging the attempt.
    # The threshold sits above the longest an attempt may take
    # (OutboundDeliverer::MAX_SESSION_DEADLINE plus its lookups), so a
    # row this old is not one a live run is still working on.
    STUCK_AFTER = 15.minutes
    scope :stuck, -> { delivering.where(updated_at: ...STUCK_AFTER.ago) }

    # What is kept of an error: last_error is shown in the outbox and
    # quoted in the bounce, and most of it is text a remote server chose.
    # A reply runs to 512 octets a line by RFC 5321 4.5.3.1.5, so 500
    # bytes holds the host name and the line that matters.
    MAX_ERROR_BYTES = 500

    # +text+ as valid UTF-8 on one line, without control or invisible
    # format characters (terminal escapes, bidi overrides), cut to
    # MAX_ERROR_BYTES.
    def self.clean_error(text)
      text.to_s.dup.force_encoding(Encoding::UTF_8).scrub("?")
          .gsub(/[[:cntrl:]\p{Cf}\s]+/, " ").strip.truncate_bytes(MAX_ERROR_BYTES, omission: "...")
    end

    # Finished rows are not kept forever (prune!, scheduled daily by the
    # host app). A row holds the whole message once per recipient, and
    # nothing but the outbox page's delete button ever removed one. The
    # body goes first, after DATA_RETENTION: by then nothing can still
    # need it (the retry schedule is under a day; a bounce quotes it when
    # the row fails, not later). The emptied row stays until RETENTION so
    # the outbox history, VERP bounce attribution (IngestBounceJob) and
    # the complaint check (IngestFblReportJob::COMPLAINT_WINDOW, which
    # DATA_RETENTION must not undercut) keep working for late arrivals.
    DATA_RETENTION = 30.days
    RETENTION = 90.days

    # Empties +data+ of sent and failed rows older than DATA_RETENTION and
    # deletes those older than RETENTION, by when the row was finished
    # (updated_at: neither statement touches it). Queued rows are never
    # pruned, whatever their age. Returns [emptied, deleted].
    def self.prune!(now: Time.current)
      finished = where(status: %i[sent failed])
      deleted = finished.where(updated_at: ...(now - RETENTION)).delete_all
      emptied = finished.where(updated_at: ...(now - DATA_RETENTION)).where.not(data: "").update_all(data: "")
      [ emptied, deleted ]
    end

    def domain
      recipient.split("@").last.to_s.downcase
    end

    # Queued by SendDmarcReportsJob / SendTlsRptReportsJob: the sender is a
    # hosted domain's dmarc@ or tls-rpt@ account. Report mail goes out
    # under VERP and a hard bounce suppresses its rua address for a
    # cooldown (AggregateReportJob) - machine-to-machine feedback that
    # nobody reads a bounce for.
    REPORT_LOCAL_PARTS = [ Domain::DMARC_LOCAL_PART, Domain::TLS_RPT_LOCAL_PART ].freeze

    def aggregate_report?
      local, _, sender_domain = mail_from.to_s.downcase.partition("@")
      REPORT_LOCAL_PARTS.include?(local) && sender_domain.present? && Domain.exists?(name: sender_domain)
    end

    # -- sender DSN requests (RFC 3461), recorded at submission time ------

    def notify_set
      dsn_notify.to_s.upcase.split(",").map(&:strip)
    end

    # An absent NOTIFY defaults to failure-only notification (RFC 3461
    # 4.1); NEVER suppresses everything.
    def wants_failure_dsn? = dsn_notify.blank? || notify_set.include?("FAILURE")
    def wants_success_dsn? = notify_set.include?("SUCCESS")
    # Delay DSNs without a NOTIFY are at the MTA's discretion; we send one.
    def wants_delay_dsn?   = dsn_notify.blank? || notify_set.include?("DELAY")

    # When retries will exhaust, for the delayed DSN's Will-Retry-Until:
    # the earliest the last attempt can happen.
    def retry_deadline
      (created_at || Time.current) + RETRY_HORIZON
    end

    def record_success!
      update!(status: :sent, sent_at: Time.current, last_error: nil)
    end

    # Transient errors back off and retry; permanent errors (or exhausted
    # retries) mark the row failed. Returns :failed or :deferred so the
    # caller knows whether to generate a bounce.
    def record_failure!(error, permanent:)
      error = self.class.clean_error(error)
      if permanent || attempts + 1 >= MAX_ATTEMPTS
        update!(status: :failed, attempts: attempts + 1, last_error: error)
        :failed
      else
        update!(
          status: :pending,
          attempts: attempts + 1,
          last_error: error,
          next_attempt_at: BACKOFF_MINUTES[attempts].minutes.from_now
        )
        :deferred
      end
    end
  end
end

ActiveSupport.run_load_hooks :mail_on_rails_smtp_outbound_message, MailOnRails::SmtpOutboundMessage
