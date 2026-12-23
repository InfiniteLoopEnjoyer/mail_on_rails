# frozen_string_literal: true

module MailOnRails
  # Base class for the gem's jobs. The host app supplies the Active Job
  # queue adapter; retry/discard policy can be added via the load hook.
  class BaseJob < ActiveJob::Base
    private

    # Decides whether an inbound report (fbl@/dmarc@/tls-rpt@) may be
    # acted on: its From: must be DMARC-aligned (so it isn't spoofed) AND
    # match an entry of report_reporter_allowlist. Anyone can pass DMARC
    # for their own domain, so a bare DMARC pass is not proof of a real
    # reporter - the allowlist names whom we believe (audit H1).
    #
    # An entry is one of two things:
    #
    #   local@domain - that exact From: address and no other. The only
    #                  honest way to name a reporter that sends from a
    #                  mailbox provider's own domain (Microsoft's JMRP
    #                  comes from staff@hotmail.com): listing hotmail.com
    #                  as a domain trusted everyone with a free mailbox
    #                  there, whose ordinary mail passes DMARC too.
    #   domain       - any address at the domain or below it, so
    #                  "google.com" also trusts "noreply.google.com". For
    #                  domains nobody outside the provider can send from.
    #
    # Returns the reason for the caller's log line; nil means trusted.
    def report_reporter_untrusted_reason(email_message)
      return "report itself did not pass DMARC" unless email_message.auth_result("dmarc") == "pass"

      address = email_message.from_address.to_s.downcase.strip
      domain = address.split("@").last.to_s
      return "no From: domain" if domain.empty?

      trusted = MailOnRails::Settings[:report_reporter_allowlist].any? do |entry|
        entry = entry.to_s.downcase.strip.delete_prefix("@")
        next false if entry.empty?

        entry.include?("@") ? address == entry : (domain == entry || domain.end_with?(".#{entry}"))
      end
      trusted ? nil : "#{address} is not on report_reporter_allowlist"
    end
  end
end

ActiveSupport.run_load_hooks :mail_on_rails_base_job, MailOnRails::BaseJob
