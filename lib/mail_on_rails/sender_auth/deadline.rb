# frozen_string_literal: true

require_relative "dns"

module MailOnRails
  module SenderAuth
    # A wall-clock budget for verifying one message. Every limit the
    # verifiers had was a count (SPF's ten mechanisms, five DKIM
    # signatures, ten ARC sets), and a count times a slow nameserver the
    # sender chose is still minutes of one session thread.
    #
    # Nothing is interrupted: the budget is consulted between steps
    # (before each DNS lookup, each signature, each ARC instance), so a
    # verification overruns it by at most the step in flight - one lookup,
    # Dns::TIMEOUT per nameserver.
    #
    # Expired is a Dns::TempError on purpose. A step that was not allowed
    # to start is a lookup that did not answer, and every verifier already
    # turns that into its own temperror.
    class Deadline
      class Expired < Dns::TempError; end

      # The verifiers' five-method resolver interface, each call preceded
      # by the budget check.
      class Resolver
        def initialize(resolver, deadline)
          @resolver = resolver
          @deadline = deadline
        end

        %i[txt a aaaa mx ptr].each do |type|
          define_method(type) do |name|
            @deadline.check!
            @resolver.public_send(type, name)
          end
        end
      end

      # +seconds+ nil means no limit. +clock+ is a monotonic one, for
      # tests to steer. +parent+ is the budget this one is a share of (see
      # #within).
      def initialize(seconds, clock: nil, parent: nil)
        @clock = clock
        @at = seconds && now + seconds
        @parent = parent
        @tripped = false
      end

      def expired?
        !@at.nil? && now >= @at
      end

      # True once some step was refused - the verdicts are incomplete.
      # Running out the clock after the last step refuses nothing and is
      # not a trip.
      def tripped?
        @tripped
      end

      def check!
        return unless expired?

        trip
        raise Expired, "sender verification deadline exceeded"
      end

      # A budget of at most +seconds+ that also ends when this one does,
      # and trips this one when it trips.
      def within(seconds)
        remaining = @at ? [ @at - now, seconds ].min : seconds
        self.class.new(remaining, clock: @clock, parent: self)
      end

      # +resolver+ behind this budget: each lookup is checked first.
      def guard(resolver)
        Resolver.new(resolver, self)
      end

      protected

      def trip
        @tripped = true
        @parent&.trip
      end

      private

      def now
        @clock ? @clock.call : Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
