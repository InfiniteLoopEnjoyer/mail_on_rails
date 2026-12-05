# frozen_string_literal: true

require_relative "denylist"
require_relative "ip"

module MailOnRails
  module Netserv
    # The networks a login may come from (the login_allowed_countries and
    # login_allowed_networks settings), read through the store's
    # login_allowed_cidrs. The mirror image of the Denylist and the same
    # machinery: a parsed snapshot keyed by prefix, refreshed at most once
    # per TTL and only when the store's fingerprint of the list moved.
    #
    # Nothing is refused at accept. The store asks this when a login is
    # attempted (Store::Base#authenticate, #scram_credentials) and fails
    # the login whatever the password, so the attempt is still counted,
    # logged and banned like any other failure - a silent close would
    # hide who is trying. Only logins are affected: mail arriving on the
    # MX port never authenticates.
    #
    # An empty list means the feature is off, not "nobody may log in":
    # the store returns no networks when neither setting is set and when
    # the country ranges have not been imported yet, and a store error
    # keeps the last good list. Every way this can fail leaves logins to
    # the password alone - the ban list and the auth throttle still
    # apply - rather than locking the mailbox's owner out.
    class LoginAllowlist < Denylist
      def initialize(store, ttl: TTL)
        super(store, ttl: ttl, list: :login_allowed_cidrs, stamp: :login_allowed_cidrs_stamp)
      end

      # True when the list is in force and +ip+ is outside it. A local
      # peer (loopback, a container bridge, RFC 1918) is never refused:
      # behind a proxy or Docker's userland proxy that address is every
      # client at once. Neither is a peer whose address cannot be read.
      def refuses?(ip)
        return false if ip.nil? || empty?
        return false if Netserv.local?(ip)

        !banned?(ip)
      end
    end
  end
end
