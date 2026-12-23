# frozen_string_literal: true

require "mail_on_rails/netserv/ip"

module MailOnRails
  # The live connection table: what Netserv::Server#connections returns,
  # projected into the database by each server's Netserv::OpsSync so the
  # admin UI (and /metrics) can show live sessions from any process. One
  # row per open connection; replaced wholesale per listener whenever the
  # listener's picture changes, and gone when the connection closes (or
  # when its listener goes stale - see Listener.prune_stale!).
  #
  # The counterpart to ClosedConnection (history): this table is bounded
  # by the listeners' connection caps, so it needs no rollup.
  class OpenConnection < Record
    belongs_to :listener, primary_key: :listener_id, foreign_key: :listener_id, inverse_of: :open_connections

    scope :for_protocol, ->(protocol) { where(protocol: protocol.to_s) }

    class << self
      # Live rows for a protocol, oldest connection first, restricted to
      # listeners that are still heartbeating (a stale listener's rows are
      # swept shortly; until then they must not show as live).
      def live(protocol, stale_after = Listener.stale_after)
        live_ids = Listener.for_protocol(protocol).fresh(stale_after).select(:listener_id)
        for_protocol(protocol).where(listener_id: live_ids).order(:connected_at, :id)
      end

      # Replaces one listener's rows with +rows+ (the plain-values hashes
      # from Server#connections, keyed by connection_id). Delete + insert
      # in one transaction rather than an upsert: portable across the
      # three adapters and the set is small (at most the listener's cap).
      def replace_for!(listener_id, protocol, rows)
        now = Time.current
        records = rows.map do |row|
          row = row.symbolize_keys
          {
            listener_id: listener_id,
            connection_id: row.fetch(:connection_id),
            protocol: protocol.to_s,
            peer_ip: row[:peer_ip],
            port: row[:port],
            role: row[:role]&.to_s,
            connected_at: row[:connected_at],
            tarpit: row[:tarpit],
            username: row[:user] || row[:username],
            helo: row[:helo],
            messages: row[:messages],
            tls: row[:tls].nil? ? nil : row[:tls] ? true : false,
            state: row[:state],
            created_at: now,
            updated_at: now
          }
        end
        transaction do
          where(listener_id: listener_id).delete_all
          insert_all(records) if records.any?
        end
      end

      # The live half of ClosedConnection.worked_from?: is a session from
      # this address's throttle key logged in (canary accounts aside) or
      # delivering right now? History rows are only written at close, and a
      # phone holds its authenticated IDLE connection open for half an hour
      # while it abandons sibling sockets before login - without this, the
      # idle ban would see only the abandoned ones. No throttle_key column
      # here, so the key is compared in Ruby; the working rows are bounded
      # by the listeners' connection caps. Deliberately not restricted to
      # fresh listeners: a stale row errs toward not banning.
      def working_from?(ip)
        return false if ip.blank?

        key = Netserv.throttle_key(ip)
        canaries = EmailAccount.honeypots.pluck(:email)
        where.not(username: nil).or(where(messages: 1..)).pluck(:peer_ip, :username, :messages).any? do |peer, user, messages|
          next false unless Netserv.throttle_key(peer) == key

          messages.to_i.positive? || (user.present? && canaries.exclude?(user))
        end
      end

      # The live half of ClosedConnection.login_sources and
      # delivery_sources: the throttle keys of sessions logged in (canary
      # accounts aside) or delivering right now. Bounded by the listeners'
      # connection caps.
      def login_sources
        canaries = EmailAccount.honeypots.pluck(:email)
        where.not(username: nil).where.not(peer_ip: nil).pluck(:peer_ip, :username)
             .filter_map { |peer, user| Netserv.throttle_key(peer) if canaries.exclude?(user) }.uniq
      end

      def delivery_sources
        where(messages: 1..).where.not(peer_ip: nil).pluck(:peer_ip).map { |peer| Netserv.throttle_key(peer) }.uniq
      end

      # The live half of AuthThrottle.known_source?: is a session from this
      # address's throttle key logged in as +account+ right now? Same shape
      # as working_from? - the key is compared in Ruby over rows the
      # connection caps bound - but for one named account only.
      def logged_in_from?(ip, account)
        return false if ip.blank? || account.blank?

        key = Netserv.throttle_key(ip)
        where(username: account).pluck(:peer_ip).any? { |peer| Netserv.throttle_key(peer) == key }
      end
    end

    def user = username
  end
end
