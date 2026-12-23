# Re-fetches every cached MTA-STS policy from its policy host and
# restarts its max_age (MtaStsPolicy#revalidate!), as RFC 8461 section
# 10.2 asks of senders. Deliveries alone never do this: an unchanged
# TXT id fetches nothing, so without the job every policy lapsed exactly
# max_age after it was first seen, and at that moment a stripped or
# timed-out _mta-sts answer read as "this domain has no policy". Scheduled
# from the host app's config/recurring.yml, more often than daily: a
# max_age of one day is common, and a refresh that came a minute later
# than yesterday's would leave that minute uncovered.
module MailOnRails
  class RefreshMtaStsPoliciesJob < BaseJob
    queue_as :default

    # The policy hosts are whatever domains mail was sent to, and each
    # fetch may take MtaStsPolicy::DEADLINE: one run stops starting new
    # fetches after this long. Rows are taken least recently fetched
    # first, so what one run leaves the next begins with.
    RUN_BUDGET = 10.minutes
    # A policy that has been expired this long without one successful
    # re-fetch is a domain that stopped publishing it; the row has had no
    # effect on delivery since it expired and is not asked about again.
    FORGET_AFTER = 30.days

    def perform
      return unless MailOnRails::Settings[:mta_sts]

      deadline = RUN_BUDGET.from_now
      MtaStsPolicy.order(:fetched_at, :id).each do |policy|
        break if Time.current >= deadline

        refresh(policy)
      end
    end

    private

    def refresh(policy)
      policy.revalidate!
    rescue MtaStsPolicy::FetchError => e
      if policy.expired?(now: FORGET_AFTER.ago)
        policy.destroy
        Rails.logger.info "[mail_on_rails] MTA-STS policy for #{policy.domain} forgotten: expired and unfetchable " \
                          "for #{FORGET_AFTER.inspect}"
      else
        Rails.logger.warn "[mail_on_rails] MTA-STS policy refresh for #{policy.domain} failed: #{e.message}"
      end
    rescue StandardError => e
      Rails.logger.error "[mail_on_rails] MTA-STS policy refresh for #{policy.domain} raised #{e.class}: #{e.message}"
    end
  end
end
