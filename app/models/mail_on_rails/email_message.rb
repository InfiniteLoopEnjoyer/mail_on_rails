require "mail_on_rails/clamav_scanner"
require "mail_on_rails/mime_limits"

module MailOnRails
  class EmailMessage < Record
    # Raised by deliver_raw when storing the message would push the account
    # past its storage quota (EmailAccount#quota_bytes).
    class OverQuota < StandardError; end

    # What the Mail gem can raise while parsing attacker-shaped input.
    # SystemStackError (a deeply nested MIME tree) is an Exception, not a
    # StandardError, so every rescue around a Mail-gem walk names it
    # explicitly - a bare `rescue` would let it escape deliver_raw or a
    # web render.
    PARSE_ERRORS = [ StandardError, SystemStackError ].freeze

    # What text_body shows for a message whose MIME structure is past
    # MimeLimits: the raw source is stored intact, it just isn't walked.
    TOO_COMPLEX_NOTICE = "[This message's MIME structure is too complex to render " \
                         "(more than #{MimeLimits::MAX_DEPTH} nested levels or #{MimeLimits::MAX_PARTS} parts); " \
                         "its raw source is stored intact.]"

    belongs_to :mailbox

    serialize :flags, coder: JSON

    validates :uid, presence: true, uniqueness: { scope: :mailbox_id }

    # Bounds on a message's IMAP keywords - the flags that are not system
    # flags (those start with a backslash and do not count). Every session
    # that selects a mailbox holds all its messages' flags and re-reads
    # them on each poll, so 128 keywords of 255 bytes on every message of a
    # large folder was megabytes per session and per NOOP. Real keywords
    # ($Forwarded, $MDNSent, NonJunk, $label1 ...) are a handful of short
    # atoms; 32 of them and 1 KiB in total is several times what any
    # client sets. Checked here so every writer is covered, not only the
    # IMAP STORE path.
    MAX_KEYWORDS = 32
    MAX_KEYWORD_BYTES = 1024

    validate :keywords_within_limits, if: :will_save_change_to_flags?

    # CONDSTORE/QRESYNC (RFC 7162): every content mutation carries the
    # mailbox's next mod-sequence so IMAP clients can sync incrementally;
    # destroys additionally leave a tombstone for VANISHED (EARLIER).
    before_create { self.modseq = mailbox.claim_modseq! }
    after_update :bump_modseq_on_flag_change
    # Everything a destroy does besides the DELETE - the tombstone here,
    # the storage accounting below - happens only when this destroy is the
    # one that removed the row. Two sessions that both loaded a message
    # and both destroy it (two devices expunging, two moves) would
    # otherwise both run the callbacks, the second for a DELETE that
    # matched nothing: used_bytes went down twice and a second tombstone
    # was written. claim_row_for_destroy settles which of them it is.
    before_destroy :claim_row_for_destroy
    after_destroy :record_tombstone, if: :row_deleted?

    # Storage accounting: the account's used_bytes tracks the sum of its
    # message sizes incrementally (atomic SQL increments), so the quota
    # check on delivery is a column read, not an aggregate over raw bytes.
    after_create { EmailAccount.update_counters(mailbox.email_account_id, used_bytes: size) }
    after_destroy(if: :row_deleted?) { EmailAccount.release_bytes(mailbox.email_account_id, size) }

    # Turbo broadcasts attach via ActiveSupport.on_load(:mail_on_rails_email_message).

    # Bounds body_text at write time (in characters). On PostgreSQL the
    # generated search_vector column re-caps in SQL, but an unbounded
    # write could push the tsvector past Postgres's 1 MiB limit and turn a
    # huge inbound message into a failed delivery.
    SEARCHABLE_TEXT_LIMIT = 100_000

    # Full-text search over subject/from/to/body_text. On PostgreSQL it
    # hits the stored search_vector - websearch_to_tsquery gives "words,
    # "quoted phrases", OR, -exclusions" semantics and never raises on
    # user input. Other adapters use the portable substring fallback.
    scope :full_text_search, ->(query) {
      if MailOnRails::AdapterSupport.postgresql?
        where("#{table_name}.search_vector @@ websearch_to_tsquery('simple', ?)", query.to_s)
      else
        like_search(query)
      end
    }

    SEARCH_TERMS_LIMIT = 10

    # Portable search for adapters without the generated tsvector: every
    # term must appear (case-insensitive substring) in at least one of the
    # searched columns. Substrings match more generously than PostgreSQL's
    # word-level semantics, which the store contract explicitly allows.
    # "!" is the explicit LIKE escape character - SQLite has no default
    # one and MySQL double-processes backslashes.
    def self.like_search(query, columns: %w[subject from_address to_addresses body_text])
      terms = query.to_s.split(/\s+/).reject(&:empty?).first(SEARCH_TERMS_LIMIT)
      return none if terms.empty?

      terms.reduce(all) do |scope, term|
        pattern = "%#{sanitize_sql_like(term.downcase, "!")}%"
        scope.where(columns.map { |column| "LOWER(#{table_name}.#{column}) LIKE :pattern ESCAPE '!'" }.join(" OR "),
                    pattern: pattern)
      end
    end

    # Stores a raw RFC822 message into a mailbox, extracting the header
    # fields the web UI needs for listing. authenticated_as records the
    # trusted sender (nil = accepted unauthenticated / potentially spoofed).
    def self.deliver_raw(mailbox, raw, flags: [], internal_date: nil, authenticated_as: nil, auth_results: nil,
                         scan_status: nil, virus_name: nil, spam_score: nil, spam_threshold: nil, spam_action: nil,
                         enforce_quota: true)
      raw = raw.gsub(/(?<!\r)\n/, "\r\n") # normalize bare LF to CRLF

      account = mailbox.email_account
      # Header-only parse: the Mail gem reads the body lazily, so this is
      # cheap whatever the MIME structure; searchable_text below is the
      # one body walk on this path and it goes through MimeLimits.
      mail = parse(raw)
      # OBJECTID (RFC 8474): content-derived, so COPY/MOVE (which re-deliver
      # the same bytes) preserve the EMAILID.
      email_object_id = "E#{Digest::SHA256.hexdigest(raw)[0, 24]}"

      create = lambda do
        mailbox.email_messages.create!(
          uid: mailbox.claim_uid!,
          raw: raw,
          size: raw.bytesize,
          email_object_id: email_object_id,
          flags: flags,
          # RFC 3501: INTERNALDATE is the delivery time, never the sender's
          # forgeable Date: header. Callers wanting a historical date (archive
          # import, IMAP APPEND/COPY) pass internal_date explicitly.
          internal_date: internal_date || Time.current,
          message_id: message_id_text(header_field(mail, :message_id)),
          subject: header_text(header_field(mail, :subject)),
          from_address: address_list(header_field(mail, :from)).first,
          to_addresses: address_list(header_field(mail, :to)).join(", "),
          body_text: searchable_text(raw, mail: mail),
          **thread_columns(mailbox.email_account, mail, email_object_id),
          authenticated_as: authenticated_as,
          # Built from what the scorer read out of the message (signing
          # domains and the like): the same cleaning as a header value.
          auth_results: header_text(auth_results),
          scan_status: scan_status,
          virus_name: virus_name,
          spam_score: spam_score,
          spam_threshold: spam_threshold,
          spam_action: spam_action
        )
      end

      # The central storage-quota gate: every write path (SMTP DATA via the
      # mailroom, IMAP APPEND/COPY, the composer) lands here. Same-account
      # moves pass enforce_quota: false - they are net-zero, and refusing
      # "move to Trash" on a full account would lock the user out of freeing
      # space; unlimited accounts skip the gate entirely (the hot path).
      #
      # The check and the create run under a row lock on the account so
      # concurrent deliveries can't both read "room for one more" and both
      # write: with_lock opens a transaction that holds the lock through the
      # after_create used_bytes increment, so the next waiter reloads the
      # updated total. (claim_uid!/claim_modseq! then lock the mailbox row -
      # always account-then-mailbox, so no lock-order cycle.)
      return create.call unless enforce_quota && account.quota_bytes.present?

      account.with_lock do
        if account.quota_exceeded_by?(raw.bytesize)
          raise OverQuota, "#{account.email} is over its storage quota"
        end

        create.call
      end
    end

    # The Mail gem's view of raw, or nil when it can't parse it at all.
    def self.parse(raw)
      Mail.read_from_string(raw)
    rescue *PARSE_ERRORS
      nil
    end

    # One header's parsed value, nil when the message or the field can't
    # be read. The gem hands back an unstructured raw String for a header
    # it couldn't parse, so callers must not assume the documented shape.
    def self.header_field(mail, name)
      mail&.public_send(name)
    rescue *PARSE_ERRORS
      nil
    end

    # A decoded header value as a text column can hold it, nil when
    # nothing is left. The SMTP edge deletes raw NULs, but an RFC 2047
    # encoded-word carries any byte past it - "=?utf-8?q?hello=00world?="
    # is seven-bit clean on the wire and decodes to a NUL here.
    # PostgreSQL refuses NUL in text, so the INSERT raised and a message
    # the edge had already answered 250 for was lost. Line breaks and tabs
    # (an encoded CRLF would otherwise put a second "header" on screen)
    # become a space; every other control character is dropped; invalid
    # UTF-8 is scrubbed. The raw column keeps the bytes as sent.
    def self.header_text(value)
      text = value.to_s
      text = text.dup.force_encoding(Encoding::UTF_8) unless text.encoding == Encoding::UTF_8
      text.scrub.gsub(/[\t\r\n]+/, " ").gsub(/[[:cntrl:]]/, "").presence
    end

    # The longest Message-ID kept (in characters), for the message's own
    # id and for the ids its In-Reply-To and References name. message_id
    # is indexed, and a value has to fit the index: PostgreSQL refuses a
    # btree row past about 2,700 bytes, so one long (folded) Message-ID
    # made the INSERT fail - mail the edge had answered 250 for was not
    # delivered, and IMAP APPEND told the client to retry forever. 255
    # characters is at most 1,020 bytes of UTF-8, and is also what a
    # string column holds on MySQL, where a longer value is an error.
    # Real ids run to 100 characters or so; threading compares the same
    # cut on both sides, so a longer one still finds its replies.
    MAX_MESSAGE_ID_LENGTH = 255

    # A Message-ID (or one id out of In-Reply-To / References) as the
    # message_id column stores it and as lookups against it must spell
    # it: header_text's cleaning, cut to MAX_MESSAGE_ID_LENGTH.
    def self.message_id_text(value)
      header_text(value)&.slice(0, MAX_MESSAGE_ID_LENGTH).presence
    end

    # The addresses in a parsed address header, as Strings. The Mail gem
    # returns an Array of addr-specs for a good header and the raw String
    # for one it couldn't parse (`To: <<<` comes back as "<<<"); an
    # unparseable value is dropped rather than stored as an address -
    # from_address keys SenderRule and the Junk feedback, and "<" is not a
    # sender anyone meant to allow or deny. Nor is an address with a
    # control character in it (the gem decodes "=?utf-8?q?a=00b?=@x" to
    # one): dropped, not cleaned - "ad\0min@x" must not become "admin@x".
    ADDRESS_SHAPE = /\A[^\s<>@,;:"()\[\][:cntrl:]]+@[^\s<>@,;:"()\[\][:cntrl:]]+\z/

    def self.address_list(value)
      return [] unless value.is_a?(Array)

      value.filter_map do |address|
        address = address.to_s
        address = address.dup.force_encoding(Encoding::UTF_8) unless address.encoding == Encoding::UTF_8
        address if address.valid_encoding? && address.match?(ADDRESS_SHAPE)
      end
    end

    # [ count, total bytes ] of the keywords in a flag list (system flags,
    # which start with a backslash, are not keywords).
    def self.keyword_load(flags)
      keywords = Array(flags).map(&:to_s).reject { |flag| flag.start_with?("\\") }
      [ keywords.size, keywords.sum(&:bytesize) ]
    end

    # True when a flag list is within MAX_KEYWORDS and MAX_KEYWORD_BYTES.
    def self.keywords_within_limits?(flags)
      count, bytes = keyword_load(flags)
      count <= MAX_KEYWORDS && bytes <= MAX_KEYWORD_BYTES
    end

    # True when the sender authenticated, i.e. the From is verified, not spoofed.
    def authenticated?
      authenticated_as.present?
    end

    # One of "pass"/"fail"/"none"/... - parsed out of the recorded
    # Authentication-Results-style string (the app computes these SPF/DKIM/DMARC
    # verdicts via rspamd; the SMTP edge only forwards the connection facts).
    def auth_result(mechanism)
      auth_results.to_s[/\b#{mechanism}=(\w+)/, 1]
    end

    # A local authenticated submitter, or a remote sender whose visible
    # From: domain passed DMARC - either way the From is not spoofed.
    def sender_verified?
      authenticated? || auth_result("dmarc") == "pass"
    end

    # The DMARC verdict the mailroom records, in place of whatever was
    # computed, for a message whose From header the SMTP edge read
    # differently to the address stored here (MailroomMailbox
    # #from_mismatch?): the edge's check was about some other domain, so
    # from_address is a claim nothing evaluated. Reading as dmarc=fail
    # keeps every consumer of auth_result("dmarc") - sender_verified?,
    # BIMI, the report-reporter gate - on the safe side without knowing
    # the reason; from_mismatch? is for a view that wants to state it.
    FROM_MISMATCH_VERDICT = "dmarc=fail (from header mismatch)"

    def from_mismatch?
      auth_results.to_s.include?(FROM_MISMATCH_VERDICT)
    end

    def seen?
      flags.include?("\\Seen")
    end

    def mark_seen!
      update!(flags: flags | [ "\\Seen" ]) unless seen?
    end

    # True once the inbound pipeline recorded any verdict (sender-auth, virus,
    # or spam). Received mail has these; outbound Sent copies don't. Gates the
    # analysis footer in the message view.
    def analyzed?
      scan_status.present? || auth_results.present? || spam_score.present?
    end

    # True for a message the mailroom filed, as far as the row can show:
    # only the mailroom records a spam score or sender-auth verdicts (a
    # move carries them along; IMAP APPEND, an import and the composer
    # cannot set them). Mail that arrived while rspamd was off or
    # unreachable has neither and reads false - which errs on the side of
    # not trusting it. Gates what may train the shared spam classifier
    # (JunkFeedback, LearnSpamJob).
    def arrived_through_mailroom?
      !spam_score.nil? || auth_results.present?
    end

    scope :arrived_through_mailroom, -> {
      where.not(spam_score: nil).or(where.not(auth_results: [ nil, "" ]))
    }

    # rspamd called it spam - the stored-column mirror of
    # RspamdAnalyzer::Result#spam?: any action past plain
    # acceptance/greylisting.
    def spam?
      spam_action.present? && ![ "no action", "greylist" ].include?(spam_action)
    end

    # Re-delivers this message into another mailbox of the same account and
    # removes it here (IMAP MOVE semantics: new UID + tombstone, EMAILID
    # preserved because it is content-derived). Every recorded verdict moves
    # with it - the analysis happened to the bytes, not to the folder.
    # A move into or out of Junk is also the user's spam verdict on the
    # sender (JunkFeedback); `source` labels who moved it (imap, web).
    # Returns the new row.
    def move_to!(dest, source: "move")
      origin = mailbox
      moved = nil
      transaction do
        # The row lock comes first: two sessions moving the same message
        # would otherwise both copy it before either deleted it, and the
        # destination kept two. The second one waits here and then finds
        # the message gone - RecordNotFound, like any other vanished row.
        raise ActiveRecord::RecordNotFound.new("message #{id} is gone", self.class, "id", id) unless lock_row

        # enforce_quota: false - a move within the account is net-zero.
        moved = EmailMessage.deliver_raw(dest, raw, flags: flags, internal_date: internal_date,
                                         authenticated_as: authenticated_as, auth_results: auth_results,
                                         scan_status: scan_status, virus_name: virus_name,
                                         spam_score: spam_score, spam_threshold: spam_threshold,
                                         spam_action: spam_action, enforce_quota: false)
        destroy!
      end
      JunkFeedback.filed(moved, from: origin, to: dest, source: source)
      moved
    end

    def parsed
      @parsed ||= Mail.read_from_string(raw)
    end

    # An unsent message the user is still writing. \Draft is the flag every
    # mail client sets for this, so it - not the folder name - is what
    # decides whether the web UI opens a message to read or to keep writing.
    def draft?
      flags.any? { |flag| flag.casecmp?("\\Draft") }
    end

    # Attachment metadata for the web UI. The MIME position keys the download
    # URL - filenames repeat and would need escaping rules; a position needs
    # neither.
    Attachment = Data.define(:index, :filename, :content_type, :size)

    def attachments
      @attachments ||= begin
        Array(body_mail&.attachments).each_with_index.map do |part, index|
          Attachment.new(index: index,
                         filename: part.filename.presence || "attachment-#{index + 1}",
                         content_type: part.mime_type.presence || "application/octet-stream",
                         size: part.body.decoded.bytesize)
        end
      rescue *PARSE_ERRORS
        []
      end
    end

    # Attachments open only once something vouched for the message: clamav
    # pronounced it clean, or the mailbox owner wrote it themselves (Sent
    # copies and drafts never pass through the scanner). Infected, "unscanned"
    # (scanner was down), and never-scanned mail render without links.
    def attachments_downloadable?
      scan_status == "clean" || authored_by_owner?
    end

    # Gates the manual scan button and its endpoint: any message can be
    # (re)scanned while the scanner is on, except the owner's own writing
    # (Sent copies, drafts) - there authorship, not a verdict, is what
    # vouches, and a scan banner on your own mail would only mislead.
    def rescannable?
      MailOnRails::ClamavScanner.enabled? && !draft? && !authored_by_owner?
    end

    # RFC 5322 threading ancestry (space-joined message-ids), denormalised
    # into references_ids at delivery time; feeds reply building and
    # threading.
    def references
      references_ids
    end

    # The threading columns for a message about to be stored: its ancestry
    # headers plus the thread_id they resolve to.
    def self.thread_columns(account, mail, fallback_anchor)
      # message_id_text: these are stored, and matched against message_id
      # in resolve_thread_id - a NUL fails that query on PostgreSQL too,
      # and an id is compared as the column holds it (same cleaning, same
      # cut).
      in_reply_to = message_id_text(Array(header_field(mail, :in_reply_to)).first)
      references = Array(header_field(mail, :references)).filter_map { |id| message_id_text(id) }
      {
        in_reply_to: in_reply_to,
        references_ids: references.join(" ").presence,
        thread_id: resolve_thread_id(account, references, in_reply_to,
                                     message_id_text(header_field(mail, :message_id)), fallback_anchor)
      }
    end

    # A reply adopts the thread of any ancestor already stored in the
    # account (RFC 8474 THREADID is account-wide, not per-mailbox, so
    # copies and Sent counterparts land in the same thread). With no stored
    # ancestor the id derives deterministically from the chain's root (the
    # first reference) or the message's own id - so a thread converges on
    # one id even when its messages arrive out of order - and a message
    # with neither falls back to its content hash: a thread of its own.
    def self.resolve_thread_id(account, references, in_reply_to, message_id, fallback_anchor)
      ancestors = (references + [ in_reply_to ]).compact.uniq
      if ancestors.any?
        parent = joins(:mailbox).where(Mailbox.table_name => { email_account_id: account.id }, message_id: ancestors)
                                .where.not(thread_id: nil).order(:id).first
        return parent.thread_id if parent
      end

      "T#{Digest::SHA256.hexdigest(ancestors.first || message_id || fallback_anchor)[0, 24]}"
    end

    # Best-effort plain-text body for the web UI. A message past MimeLimits
    # is never walked: the reader gets a notice, and the raw source.
    def text_body
      return TOO_COMPLEX_NOTICE if mime_too_complex?

      self.class.plain_text(body_mail, raw)
    end

    # True when the stored message's MIME structure is past what the
    # pipeline walks (see MimeLimits); such a message renders opaque.
    def mime_too_complex?
      @mime_too_complex = MimeLimits.too_complex?(raw) unless defined?(@mime_too_complex)
      @mime_too_complex
    end

    # The body_text column's value: the body as plain text, made safe for
    # a text column (valid UTF-8, no NULs) and bounded so the generated
    # tsvector over it on PostgreSQL can't blow the delivery INSERT. A
    # message past MimeLimits gets no body text at all: the guard runs
    # before the Mail gem ever walks the tree, so a hostile structure costs
    # one linear pass over the bytes, never a stack blow-up in delivery.
    def self.searchable_text(raw, mail: nil)
      return "" if MimeLimits.too_complex?(raw)

      text = plain_text(mail || parse(raw), raw)
      text.dup.force_encoding(Encoding::UTF_8).scrub.delete("\u0000")[0, SEARCHABLE_TEXT_LIMIT].to_s
    end

    # The body as displayable/searchable plain text: the text part when the
    # message has one, the tag-stripped HTML otherwise (including single-part
    # text/html messages), and the raw bytes past the header split when
    # parsing failed (mail: nil included). Callers bound the structure
    # (MimeLimits) before handing a mail in; the rescue is the backstop.
    def self.plain_text(mail, raw)
      return unparsed_body(raw) unless mail

      part = mail.text_part || (mail if !mail.multipart? && mail.mime_type != "text/html")
      if part
        decoded_utf8(part)
      else
        html_part = mail.html_part || (mail if !mail.multipart? && mail.mime_type == "text/html")
        html = html_part && decoded_utf8(html_part)
        html ? html.gsub(/<[^>]+>/, " ").squish : ""
      end
    rescue *PARSE_ERRORS
      unparsed_body(raw)
    end

    def self.unparsed_body(raw)
      raw.to_s.split(/\r?\n\r?\n/, 2).last.to_s
    end

    def self.decoded_utf8(part)
      body = part.body.decoded
      charset = part.charset || "UTF-8"
      body.force_encoding(charset).encode("UTF-8", invalid: :replace, undef: :replace)
    end

    # The image types a cid: part may be inlined as - the raster types
    # EmailHtmlSanitizer admits in a data: URI. image/svg+xml is absent on
    # purpose: an SVG is a document (styles, links, external references),
    # not a picture.
    INLINE_IMAGE_TYPES = %w[image/png image/gif image/jpeg image/jpg image/webp image/bmp].freeze

    # Bounds on what inline_images hands the sanitizer. One image may be
    # at most the whole per-message inline budget the sanitizer keeps
    # (EmailHtmlSanitizer::INLINE_IMAGE_BUDGET, 4 MiB of decoded bytes): a
    # larger one could never be shown, so it is not kept for the render.
    # 100 parts is far past any real newsletter (a few dozen logos and
    # icons) and bounds the table a hostile message can make this build.
    MAX_INLINE_IMAGE_BYTES = 4 * 1024 * 1024
    MAX_INLINE_IMAGES = 100

    # The largest HTML part (decoded, as UTF-8 bytes) the web UI renders.
    # Sanitising is a parse plus a node-by-node walk in Ruby, about 5 s of
    # CPU per MiB of small elements, repeated on every view; the SMTP edge
    # accepts 24 MiB. Real newsletters are tens to a few hundred KiB
    # (Gmail clips at 102 KiB), so 1 MiB is far above legitimate mail.
    # A larger part is not rendered: html_body returns nil, the reader
    # gets the plain-text view, and html_too_large? says why.
    MAX_HTML_BYTES = 1024 * 1024

    # What a view can show beside the plain-text fallback of a message
    # whose HTML part is past MAX_HTML_BYTES.
    HTML_TOO_LARGE_NOTICE = "This message's HTML part is larger than #{MAX_HTML_BYTES / 1_048_576} MiB and is not " \
                            "rendered; the plain-text version is shown instead. The raw source is stored intact."

    # "Does an HTML rendering exist" check for the view toggle: true only
    # when html_body would return one, so not for an HTML part past
    # MAX_HTML_BYTES (see html_too_large?).
    def html_part?
      html_source.present? && !html_too_large?
    rescue *PARSE_ERRORS
      false
    end

    # True when the message has an HTML part that html_body refuses to
    # render because it is past MAX_HTML_BYTES - the one case where
    # html_body's nil does not mean "no HTML part". Memoized, and settled
    # by html_body itself when that ran first, so asking costs no second
    # decode.
    def html_too_large?
      return @html_too_large if defined?(@html_too_large)

      part = html_source
      @html_too_large = part ? decoded_utf8(part).bytesize > MAX_HTML_BYTES : false
    rescue *PARSE_ERRORS
      @html_too_large = false
    end

    # Sanitised HTML body for the web UI: nil when the message has no HTML
    # part, when its structure is past MimeLimits, or when the part is
    # past MAX_HTML_BYTES (html_too_large? tells that case apart - the
    # sanitizer is never run on it). Safety lives in EmailHtmlSanitizer
    # plus the sandboxed iframe the view puts the result in; remote images
    # stay blocked unless the reader asked for them on this visit.
    def html_body(allow_remote_images: false)
      part = html_source
      return nil unless part

      html = decoded_utf8(part)
      return nil if (@html_too_large = html.bytesize > MAX_HTML_BYTES)

      EmailHtmlSanitizer.sanitize(html,
                                  inline_images: inline_images,
                                  allow_remote_images: allow_remote_images)
    rescue *PARSE_ERRORS
      nil
    end

    private

    # The parsed message for body walks (text/html parts, attachments,
    # inline images): nil when the structure is past MimeLimits or the Mail
    # gem can't parse it, so every walk above degrades to "no such part".
    # `parsed` itself stays available for header reads, which the gem
    # serves without touching the body.
    def body_mail
      return nil if mime_too_complex?

      parsed
    rescue *PARSE_ERRORS
      nil
    end

    def html_source
      mail = body_mail
      return nil unless mail

      mail.html_part || (mail if !mail.multipart? && mail.mime_type == "text/html")
    end

    # cid:-referenced images for html_body, keyed by bare Content-ID. Gated by
    # the same vouching rule as attachment downloads: embedding an image part
    # into the page is serving its bytes, so an unscanned or infected message
    # renders with its inline images dead just like its attachment links.
    # Only the raster types in INLINE_IMAGE_TYPES, only parts up to
    # MAX_INLINE_IMAGE_BYTES, and at most MAX_INLINE_IMAGES of them: what
    # is left out is still listed (and downloadable) as an attachment.
    def inline_images
      mail = body_mail
      return {} unless mail && attachments_downloadable? && mail.multipart?

      images = {}
      mail.all_parts.each do |part|
        next unless part.content_id.present? && INLINE_IMAGE_TYPES.include?(part.mime_type.to_s.downcase)

        data = part.body.decoded
        next if data.bytesize > MAX_INLINE_IMAGE_BYTES

        cid = part.content_id.delete_prefix("<").delete_suffix(">")
        images[cid] = EmailHtmlSanitizer::InlineImage.new(content_type: part.mime_type.to_s.downcase, data: data)
        break if images.size >= MAX_INLINE_IMAGES
      end
      images
    rescue *PARSE_ERRORS
      {}
    end

    def decoded_utf8(part)
      self.class.decoded_utf8(part)
    end

    def authored_by_owner?
      authenticated_as.present? && authenticated_as.casecmp?(mailbox.email_account.email)
    end

    # A row stored before the limits existed may be over them; it must
    # still take a flag change that does not add to its keywords (\Seen
    # on first open, a keyword removed), so only growth past a limit is
    # refused.
    def keywords_within_limits
      return if self.class.keywords_within_limits?(flags)

      count, bytes = self.class.keyword_load(flags)
      was_count, was_bytes = self.class.keyword_load(flags_in_database)
      return if persisted? && count <= was_count && bytes <= was_bytes

      errors.add(:flags, "hold too many keywords (at most #{MAX_KEYWORDS}, and #{MAX_KEYWORD_BYTES} bytes in total)")
    end

    def bump_modseq_on_flag_change
      update_column(:modseq, mailbox.claim_modseq!) if saved_change_to_flags?
    end

    # SELECT ... FOR UPDATE on this message's row (PostgreSQL, MySQL;
    # SQLite's single writer serializes the same section): true when the
    # row still exists, and then it is this transaction's to change until
    # it ends. A concurrent holder is waited for.
    def lock_row
      self.class.unscoped.where(id: id).lock.pick(:id).present?
    end

    # Runs inside the destroy's transaction, before the DELETE: when the
    # row is still there it is now locked, so the DELETE that follows is
    # the one that removes it; when another session already deleted it,
    # this destroy changes nothing and must account for nothing.
    def claim_row_for_destroy
      @row_deleted = lock_row
    end

    def row_deleted?
      @row_deleted == true
    end

    def record_tombstone
      return if destroyed_by_association

      ExpungedMessage.record!(mailbox, uid, mailbox.claim_modseq!)
    end
  end
end

ActiveSupport.run_load_hooks :mail_on_rails_email_message, MailOnRails::EmailMessage
