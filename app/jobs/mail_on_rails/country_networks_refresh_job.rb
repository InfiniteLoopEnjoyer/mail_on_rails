# Imports the address ranges of the login_allowed_countries setting
# (CountryNetwork - the import itself, and why it exists, live there).
# Recurring (config/recurring.yml, weekly: registrations move slowly) and
# enqueued by Setting whenever the country list changes.
module MailOnRails
  class CountryNetworksRefreshJob < BaseJob
    queue_as :default
    retry_on StandardError, wait: :polynomially_longer, attempts: 3

    def perform
      # This process may not have polled the settings table since the
      # change that enqueued the job.
      MailOnRails::Settings.refresh!
      CountryNetwork.refresh!
    end
  end
end
