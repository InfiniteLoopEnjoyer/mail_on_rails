# frozen_string_literal: true

require_relative "../settings"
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
    # the store returns no networks when neither setting is set, and when
    # only countries are set and their ranges have not been imported yet;
    # a store error keeps the last good list. Every way this can fail leaves logins to
    # the password alone - the ban list and the auth throttle still
    # apply - rather than locking the mailbox's owner out.
    class LoginAllowlist < Denylist
      def initialize(store, ttl: TTL)
        super(store, ttl: ttl, list: :login_allowed_cidrs, stamp: :login_allowed_cidrs_stamp)
      end

      # True when the list is in force and +ip+ is outside it. The only
      # addresses never refused are those in
      # login_allowlist_exempt_networks - loopback by default - and a
      # peer whose address was not available at all.
      #
      # Every local address (RFC 1918, CGNAT, ULA, link-local) used to be
      # exempt, on the reasoning that behind a proxy or Docker's userland
      # proxy such an address is every client at once. But that also put
      # everything that shares a private network with the listener inside
      # the allowlist - another container on the bridge, a tunnel
      # endpoint, the host itself - so one foothold there was a login
      # from "inside", whatever the list said. A private address is now
      # outside like any other unless the operator lists it. Behind a
      # proxy that hides client addresses the allowlist cannot tell
      # clients apart at all: there the operator lists the proxy's
      # address (and accepts that everyone behind it is inside) or leaves
      # the allowlist off. The automatic bans keep their own, wider
      # exemption for local addresses (BannedIp.create_auto_ban), so a
      # refused login from one is throttled and logged but never banned.
      def refuses?(ip)
        return false if ip.nil? || empty?
        return false if exempt?(ip)

        !banned?(ip)
      end

      private

      def exempt?(ip)
        addr = IPAddr.new(ip.to_s)
        addr = addr.native if addr.ipv4_mapped?
        exempt_networks.any? { |net| net.ipv4? == addr.ipv4? && net.include?(addr) }
      rescue IPAddr::Error
        false
      end

      # The setting, parsed once per distinct value; an entry that does
      # not parse exempts nothing.
      def exempt_networks
        raw = Settings[:login_allowlist_exempt_networks]
        cached_raw, networks = @exempt
        return networks if cached_raw == raw

        networks = raw.filter_map do |cidr|
          IPAddr.new(cidr.to_s)
        rescue IPAddr::Error
          nil
        end.freeze
        @exempt = [ raw, networks ].freeze
        networks
      end
    end
  end
end
