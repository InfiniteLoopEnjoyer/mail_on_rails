# frozen_string_literal: true

require "ipaddr"
require "set"
require_relative "../settings"
require_relative "ip"

module MailOnRails
  module Netserv
    # Which peers a listener has reason to keep room for, read by the
    # accept path's ConnLimiter. The connection cap is first come, first
    # served, and nothing a stranger has to do to hold a slot is costly:
    # ten addresses at the per-address cap used to hold every slot for as
    # long as they liked, and the owner's own mail client got "too many
    # connections". So a share of the cap is kept for sources that have
    # shown they belong here, and a stranger gets a lower per-address cap.
    #
    # Three standings:
    #
    #   :trusted  may use every slot, the kept share included: a source
    #             that logged in successfully within honeypot_collateral_days
    #             (connection history, sessions still open, and this
    #             listener's own live sessions - see observe), one inside
    #             login_allowed_networks, or a local address (behind a
    #             proxy or a bridge that address is every client at once,
    #             and holding it to a stranger's share would be an outage
    #             of our own making);
    #   :known    delivered mail in that time but never logged in: the
    #             ordinary per-address cap, but only the slots strangers
    #             share. Delivering one message is cheap, so it must not
    #             buy a way into the share kept for mailbox owners;
    #   nil       everyone else: the lower per-address cap, in the slots
    #             strangers share.
    #
    # The same shape as the Denylist: the accept thread only ever reads a
    # frozen snapshot, the OpsSync tick refreshes it (pull, at most one
    # store read per TTL), and it fails toward the behavior before it
    # existed. A store without known_sources (the memory stores), a first
    # load that has not succeeded yet, or a peer whose address could not
    # be read all mean "no distinction": every source is :trusted and the
    # caps are exactly the old ones. A store error keeps the last good
    # lists.
    class KnownSources
      TTL = 15 # seconds between store reads

      TRUSTED = :trusted
      KNOWN = :known

      Snapshot = Struct.new(:logins, :deliveries, :networks)

      def initialize(store, ttl: TTL)
        @store = store.respond_to?(:known_sources) ? store : nil
        @ttl = ttl
        @mutex = Mutex.new
        @snapshot = nil
        @live = Set.new.freeze
        @lists = nil
        @networks_raw = nil
        @networks = [].freeze
        @checked_at = nil
      end

      # False until the store has answered once: until then nobody is
      # treated as a stranger.
      def loaded? = !@snapshot.nil?

      # Lock-free, like Denylist#banned?.
      def standing(ip)
        snapshot = @snapshot
        return TRUSTED if snapshot.nil?
        return nil if ip.nil?

        addr = begin
          IPAddr.new(ip.to_s)
        rescue IPAddr::Error
          return nil
        end
        addr = addr.native if addr.ipv4_mapped?
        key = Netserv.throttle_key(addr.to_s)
        if Netserv.local?(addr) || snapshot.logins.include?(key) || @live.include?(key) ||
           snapshot.networks.any? { |net| net.ipv4? == addr.ipv4? && net.include?(addr) }
          return TRUSTED
        end

        snapshot.deliveries.include?(key) ? KNOWN : nil
      end

      # This listener's own sessions that are logged in right now, from
      # the rows Server#connections returns: a phone on a new network is
      # trusted from the tick after its first login, without waiting for
      # the store's next read.
      def observe(connections)
        @live = connections.filter_map { |row| Netserv.throttle_key(row[:peer_ip]) if row[:user] && row[:peer_ip] }
                           .to_set.freeze
      end

      # Immediate reload, bypassing the TTL (boot).
      def refresh!
        return if @store.nil?

        @mutex.synchronize { load }
        nil
      end

      # Reload if TTL seconds have passed since the last store read (the
      # OpsSync tick's call). Returns true when it read the store.
      def pull
        return false if @store.nil?

        @mutex.synchronize do
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          return false unless @checked_at.nil? || now - @checked_at >= @ttl

          load
          true
        end
      end

      private

      # Holds @mutex. Anything but the two lists (db's error hash, a
      # raise) keeps the last good ones; the networks come from the
      # settings and are re-read either way.
      def load
        @checked_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        lists = begin
          @store.known_sources
        rescue StandardError
          nil
        end
        @lists = lists if lists.is_a?(Hash) && lists[:logins].is_a?(Array) && lists[:deliveries].is_a?(Array)
        return if @lists.nil?

        @snapshot = Snapshot.new(@lists[:logins].to_set.freeze, @lists[:deliveries].to_set.freeze, allowed_networks).freeze
      end

      # login_allowed_networks, parsed once per distinct value. An entry
      # that does not parse is skipped (the setting's validator refuses
      # one in every tier; this is the reader's own belt).
      def allowed_networks
        raw = Settings[:login_allowed_networks]
        return @networks if raw == @networks_raw

        @networks_raw = raw
        @networks = raw.filter_map do |cidr|
          IPAddr.new(cidr.to_s)
        rescue IPAddr::Error
          nil
        end.freeze
      rescue StandardError
        @networks
      end
    end
  end
end
