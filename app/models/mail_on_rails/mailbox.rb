module MailOnRails
  class Mailbox < Record
    belongs_to :email_account
    has_many :email_messages, dependent: :delete_all
    has_many :expunged_messages, dependent: :delete_all

    INBOX = "INBOX"

    # Where the composer files a copy of what it sent, and where the
    # report jobs file the aggregate reports that went out under an
    # account's address.
    SENT = "Sent"

    # Where infected/unscanned inbound mail is filed for review. Hidden from
    # IMAP LIST (see ImapBackend#list_mailboxes) but an ordinary mailbox
    # otherwise, so the web UI shows it like any other folder.
    QUARANTINE = "Quarantine"

    # Where rspamd-flagged inbound mail is filed instead of INBOX, and where
    # the web UI's "Mark as spam" moves a message.
    JUNK = "Junk"

    # Where the web UI's "Delete" moves a message; deleting inside Trash is
    # permanent.
    TRASH = "Trash"

    # Where the composer autosaves (the app's EmailDraft).
    DRAFTS = "Drafts"

    # The folders the system itself files mail into or reads from. IMAP
    # clients may still rename or delete most of them (delivery recreates
    # Junk/Trash/Quarantine on demand); system? exists for surfaces that
    # choose not to offer that, such as the web folder forms.
    SYSTEM_NAMES = [ INBOX, SENT, DRAFTS, TRASH, JUNK, QUARANTINE ].freeze

    # The same bounds the IMAP server enforces on a client-supplied name
    # (ImapServer::MAX_MAILBOX_NAME_BYTES / MAX_MAILBOX_DEPTH, and its
    # mailbox_name_error). They are repeated here because the IMAP edge is
    # not the only writer: a name saved by any other caller (the web folder
    # forms, a console) must still be one every IMAP command can address
    # and echo back safely.
    MAX_NAME_BYTES = 1024
    MAX_DEPTH = 20

    # (The presence and uniqueness checks would themselves raise on a name
    # that is not valid UTF-8, and the uniqueness lookup on a NUL byte under
    # PostgreSQL, so each steps aside for a name the format check below
    # already refuses.)
    validates :name, presence: true, unless: :name_unreadable?
    # Only when the name is new or changing: rows that predate these rules
    # must keep loading and saving (claim_uid!, flag updates, renames of
    # *other* folders) whatever they are called.
    validate :name_must_be_addressable, if: -> { name_unreadable? || (name.present? && will_save_change_to_name?) }
    validates :name, uniqueness: { scope: :email_account_id }, if: -> { !name_unreadable? && name_problem.nil? }
    validate :inbox_cannot_be_renamed, on: :update

    # UIDVALIDITY (RFC 3501 2.3.1.1): with a mailbox name and a UID it must
    # name one message forever, so a mailbox created under a name that
    # existed before needs a value the earlier one never had - and a
    # greater one. It used to be the creation second: DELETE + CREATE
    # inside one second handed the new folder the old value with UIDs
    # starting again at 1, and a client showed its cached bodies for the
    # new messages. It is now this base plus the row's id. Ids are never
    # reused and only go up, so no two mailboxes ever share a value,
    # deleted ones included - which no scheme that looks at the clock and
    # the rows still present can promise, since a deleted folder leaves
    # nothing behind to look at.
    #
    # The base sits above every value the clock ever gave out (the clock
    # reaches it in 2033) and leaves 147 million ids under the column's
    # signed 32-bit ceiling - which the clock itself would have hit in
    # 2038.
    UID_VALIDITY_BASE = 2_000_000_000

    # The id is only known once the row is inserted, and the column is NOT
    # NULL: the row goes in with the base as a placeholder and gets its
    # real value in the same transaction, before anyone else can see it.
    # A caller that sets uid_validity itself keeps what it set.
    before_create do
      @uid_validity_pending = uid_validity.nil?
      self.uid_validity = UID_VALIDITY_BASE if @uid_validity_pending
    end
    after_create do
      update_columns(uid_validity: UID_VALIDITY_BASE + id) if @uid_validity_pending
    end

    # Turbo broadcasts attach via ActiveSupport.on_load(:mail_on_rails_mailbox).

    # Inbound delivery files new mail into INBOX (EmailAccount#inbox), so the
    # folder must always exist - except when the whole account is going away.
    before_destroy :prevent_inbox_deletion

    # Deleting a folder deletes its messages with delete_all, which runs no
    # per-message callback - so their bytes never came off the account's
    # used_bytes, and an account with a quota could be pinned at it with
    # nothing stored (create a folder, fill it, delete it, repeat). The
    # total is read before the association's delete (prepend: the
    # dependent: :delete_all above is itself a before_destroy) and given
    # back once the rows are gone, in the same transaction.
    before_destroy :measure_stored_bytes, prepend: true
    after_destroy :release_stored_bytes

    def inbox?
      name == INBOX
    end

    def quarantine?
      name == QUARANTINE
    end

    def junk?
      name == JUNK
    end

    def trash?
      name == TRASH
    end

    def system?
      SYSTEM_NAMES.include?(name)
    end

    # Reserves and returns the next UID for a new message.
    #
    # with_lock is SELECT ... FOR UPDATE on PostgreSQL and MySQL/InnoDB.
    # SQLite's adapter ignores the FOR UPDATE, but Rails opens its write
    # transactions in IMMEDIATE mode (single writer), so the
    # read-increment-write here is still serialized.
    def claim_uid!
      with_lock do
        uid = uid_next
        update_columns(uid_next: uid + 1)
        uid
      end
    end

    # Advances and returns the mailbox's mod-sequence (RFC 7162 CONDSTORE).
    # Every content mutation - delivery, flag change, expunge - claims one.
    def claim_modseq!
      with_lock do
        seq = highest_modseq + 1
        update_columns(highest_modseq: seq)
        seq
      end
    end

    # Substring prefilter over the JSON-serialized flags column; no
    # metacharacters, so it is portable. MySQL/SQLite match it
    # case-insensitively, which for IMAP flags (RFC 3501: case-insensitive
    # atoms) is at least as correct as PostgreSQL's case-sensitive LIKE.
    def unseen_count
      email_messages.where.not("flags LIKE ?", "%Seen%").count
    end

    private

    # nil for a usable name, else why not. Control characters cover NUL,
    # CR/LF and the rest of C0/C1 - none belongs in a folder name, and
    # CR/LF in particular would have to be quoted on every IMAP response
    # that echoes it. Edge whitespace makes two folders that look the same;
    # "inbox" in any other case is INBOX to every IMAP client (RFC 3501
    # 5.1), so a second row spelled differently could never be selected.
    def name_problem
      return nil if name.nil?
      return "is not valid UTF-8" if name_unreadable?
      return "must not contain control characters" if name.match?(/[[:cntrl:]]/)
      return "is too long (maximum is #{MAX_NAME_BYTES} bytes)" if name.bytesize > MAX_NAME_BYTES
      return "must not start or end with whitespace" if name.match?(/\A[[:space:]]|[[:space:]]\z/)
      return "must not start with / or contain an empty level" if name.start_with?("/") || name.include?("//")
      return "is nested too deeply (maximum is #{MAX_DEPTH} levels)" if name.count("/") >= MAX_DEPTH
      return "is reserved - the inbox is always spelled INBOX" if name.casecmp?(INBOX) && name != INBOX

      nil
    end

    def name_unreadable?
      name.is_a?(String) && !name.valid_encoding?
    end

    def name_must_be_addressable
      problem = name_problem
      errors.add(:name, problem) if problem
    end

    def inbox_cannot_be_renamed
      errors.add(:name, "INBOX cannot be renamed") if name_changed? && name_was == INBOX
    end

    # The mailbox row is locked first: a delivery needs that lock for its
    # UID (claim_uid!), so none can add a message between the sum and the
    # delete. Skipped when the whole account is going away - there is no
    # counter left to correct.
    def measure_stored_bytes
      return if destroyed_by_association

      self.class.unscoped.where(id: id).lock.pick(:id)
      @stored_bytes = email_messages.sum(:size)
    end

    def release_stored_bytes
      EmailAccount.release_bytes(email_account_id, @stored_bytes) if @stored_bytes
    end

    def prevent_inbox_deletion
      if inbox? && !destroyed_by_association
        errors.add(:base, "INBOX cannot be deleted")
        throw :abort
      end
    end
  end
end

ActiveSupport.run_load_hooks :mail_on_rails_mailbox, MailOnRails::Mailbox
