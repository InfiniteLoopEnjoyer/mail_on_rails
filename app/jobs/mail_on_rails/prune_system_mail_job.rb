# Deletes old mail from the machine-read accounts every hosted domain is
# given: dmarc@, tls-rpt@, fbl@, unsubscribe@ and bounce@. What arrives
# there is parsed on arrival (the ingest jobs) and kept only so a person
# can look at a recent report or bounce; the addresses are well known,
# anyone can write to them, the accounts have no quota, and nothing else
# ever removed a message from them. postmaster@ is not on the list: a
# human reads that one, and their mail is theirs to delete. Scheduled
# from the host app's config/recurring.yml.
#
# Every folder of the account is covered, Sent included - the dmarc@ and
# tls-rpt@ accounts file a copy of each report they send. Rows go through
# destroy! so each expunge leaves the tombstone IMAP clients need (as
# PurgeTrashJob does).
module MailOnRails
  class PruneSystemMailJob < BaseJob
    queue_as :default

    # Three months of raw reports is more than any of the pages built on
    # them looks back (the DMARC and TLS-RPT stats use 30 days; a
    # complaint or bounce is acted on when it arrives).
    RETENTION = 90.days

    LOCAL_PARTS = [ Domain::DMARC_LOCAL_PART, Domain::TLS_RPT_LOCAL_PART, Domain::FBL_LOCAL_PART,
                    Domain::UNSUBSCRIBE_LOCAL_PART, Domain::BOUNCE_LOCAL_PART ].freeze

    # Not loaded for a row that is only being deleted: these mailboxes
    # are the ones a stranger can fill with messages of the maximum size,
    # and a batch of those in memory would be the same problem again.
    BULK_COLUMNS = %w[raw body_text].freeze

    def perform
      cutoff = RETENTION.ago

      system_accounts.find_each do |account|
        pruned = 0
        expired(account, cutoff).find_each(batch_size: 100) do |message|
          message.destroy!
          pruned += 1
        end
        next unless pruned.positive?

        Rails.logger.info "[mail_on_rails] pruned #{pruned} message(s) older than #{RETENTION.inspect} " \
                          "from #{account.email}"
      end
    end

    private

    def expired(account, cutoff)
      EmailMessage.select(*(EmailMessage.column_names - BULK_COLUMNS))
                  .where(mailbox_id: account.mailboxes.select(:id)).where(created_at: ...cutoff)
    end

    # The accounts themselves, by address. Where an operator pointed one
    # of these addresses at a person's account with an alias instead
    # (Domain#ensure_unsubscribe_account! leaves that arrangement alone),
    # there is no account by that name and nothing is pruned.
    def system_accounts
      addresses = Domain.pluck(:name).flat_map { |name| LOCAL_PARTS.map { |local| "#{local}@#{name}" } }
      EmailAccount.where(email: addresses)
    end
  end
end
