# frozen_string_literal: true

require_relative "ip"

module MailOnRails
  module Netserv
    # Caps the number of simultaneously open connections a server will handle,
    # bounding thread and file-descriptor use under a connection flood - both
    # process-wide and per peer IP, so a single address cannot hold every
    # slot (slow-loris style). Lives on the accept side, shared by a server's
    # accept threads; a plain Mutex-guarded counter is sufficient.
    #
    # A per-address cap alone still lets a handful of addresses hold every
    # slot between them, so the cap can also be split by who is asking
    # (+standing+, a callable answering with a source's standing - see
    # Netserv::KnownSources): +reserve+ slots are kept for :trusted
    # sources, everyone else shares the rest, and a source with no
    # standing at all gets +per_unknown_ip+ connections instead of
    # +per_ip+. Without +standing+ every source is :trusted and the two
    # plain caps are all there is.
    #
    # Limits may be plain Integers or callables resolved per check - the
    # servers pass settings-backed lambdas so an admin's change applies to
    # the next accept without a restart. Existing counts are never touched
    # by a limit change: connections admitted under the old cap drain
    # naturally. Callables (the standing included) are resolved before the
    # mutex so a slow settings source can never stall the accept path's
    # accounting.
    class ConnLimiter
      TRUSTED = :trusted

      def initialize(max, per_ip: nil, reserve: nil, per_unknown_ip: nil, standing: nil)
        @max = max
        @per_ip_max = per_ip
        @reserve = reserve
        @per_unknown_ip_max = per_unknown_ip
        @standing = standing
        @count = 0
        @per_ip = Hash.new(0)
        # Connections admitted to the shared (not kept) slots, in all and
        # per key - nil included, for peers without an address.
        @shared_count = 0
        @shared = Hash.new(0)
        @mutex = Mutex.new
      end

      # Tries to reserve a slot for +ip+. Returns true if acquired, false when
      # the process-wide or per-IP cap is hit. A nil ip (peer address was
      # unavailable at accept) counts against the process-wide cap only.
      # Per-IP accounting keys on Netserv.throttle_key (the /64 for IPv6),
      # so a peer rotating through its own /64 shares one budget.
      def acquire(ip = nil)
        max = resolve(@max)
        per_ip_max = positive(resolve(@per_ip_max)) # nil/0 disables the per-IP cap
        standing = @standing ? @standing.call(ip) : TRUSTED
        shared_max = shared_slots(max) unless standing == TRUSTED
        per_ip_max = [ per_ip_max, positive(resolve(@per_unknown_ip_max)) ].compact.min if standing.nil?
        ip = Netserv.throttle_key(ip)
        @mutex.synchronize do
          return false if @count >= max
          return false if shared_max && @shared_count >= shared_max
          return false if ip && per_ip_max && @per_ip[ip] >= per_ip_max

          @count += 1
          # Per-IP accounting runs even while the per-IP cap is disabled:
          # the cap can be enabled live, and it must apply to connections
          # that are already open, not start counting from zero.
          @per_ip[ip] += 1 if ip
          unless standing == TRUSTED
            @shared_count += 1
            @shared[ip] += 1
          end
          true
        end
      end

      # Frees a slot. +ip+ must be the value the matching acquire was called
      # with - callers thread it through the session lifecycle so both sides
      # of the per-IP accounting use the same key. A source's standing may
      # have changed since its connections were admitted, so a release gives
      # back a shared slot for as long as that source still holds one:
      # which of its connections ends first makes no difference to the sums.
      def release(ip = nil)
        ip = Netserv.throttle_key(ip)
        @mutex.synchronize do
          @count -= 1 if @count.positive?
          if ip && @per_ip.key?(ip)
            @per_ip[ip] -= 1
            @per_ip.delete(ip) if @per_ip[ip] <= 0 # the table must not grow with peer history
          end
          if @shared.key?(ip)
            @shared_count -= 1 if @shared_count.positive?
            @shared[ip] -= 1
            @shared.delete(ip) if @shared[ip] <= 0
          end
        end
      end

      private

      # The slots sources without :trusted standing share: the cap less
      # the kept share. Never fewer than one, so no setting of the share
      # can close a listener to strangers altogether (an MX must take
      # mail from addresses it has never seen).
      def shared_slots(max)
        reserve = positive(resolve(@reserve))
        reserve ? [ max - reserve, 1 ].max : nil
      end

      def resolve(value) = value.respond_to?(:call) ? value.call : value
      def positive(value) = value&.positive? ? value : nil
    end
  end
end
