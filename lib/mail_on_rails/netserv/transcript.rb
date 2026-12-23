# frozen_string_literal: true

module MailOnRails
  module Netserv
    # A bounded ring buffer of one session's redacted wire dialogue, kept so a
    # honeypot hit can flush the whole exchange into a HoneypotEvent. Every
    # session owns one; a real user's is simply dropped unread when the session
    # ends, so the only cost of always keeping one is a small capped buffer.
    #
    # Owned by a single connection thread - no lock. It is never read from
    # another thread (deliberately excluded from live_info, which the ops UI
    # reads racily); the only reader is the same thread at teardown.
    #
    # Only the command/reply dialogue lands here. DATA/APPEND payloads are
    # captured separately by the session (an attacker's relay attempt is intel,
    # but a megabyte of it should not sit in this buffer), so the cap bounds
    # memory even on a canary IMAP session an attacker holds open for minutes.
    # The cap holds before AND after a trigger fires - and whatever a
    # single line holds: one longer than the whole budget is cut to fit
    # it rather than kept whole as "the last line".
    class Transcript
      DEFAULT_MAX_LINES = 1_000
      DEFAULT_MAX_BYTES = 128 * 1024

      def initialize(max_lines: DEFAULT_MAX_LINES, max_bytes: DEFAULT_MAX_BYTES)
        @max_lines = max_lines
        @max_bytes = max_bytes
        @lines = []
        @bytes = 0
      end

      def inbound(text)
        push("<= ", text)
      end

      def outbound(text)
        push("=> ", text)
      end

      # The flush: the dialogue so far, oldest first. NUL bytes are stripped
      # and invalid UTF-8 scrubbed here (not on every push - this runs only on
      # a honeypot hit): a PostgreSQL text column rejects NUL, so without this
      # an attacker could embed a NUL in a command and make the event insert
      # raise, losing the very record meant to capture them.
      def to_s
        @lines.map { |line| line.b.force_encoding("UTF-8").scrub("").delete("\u0000") }.join("\n")
      end

      def empty?
        @lines.empty?
      end

      private

      # One entry per push, whatever the bytes: a CR or LF inside +text+ is
      # flattened to its visible escape (the IMAP trace log does the same),
      # so a client line carrying "\n=> 235 Authentication successful" can
      # never read as a server reply in the stored transcript.
      def push(direction, text)
        line = fit("#{direction}#{flatten(text)}")
        @lines << line
        @bytes += line.bytesize + 1
        drop_oldest while over_cap?
        nil
      end

      # A line that alone exceeds the byte cap, cut down to it (with a
      # note of what it was). The cap used to spare the newest line
      # whatever its size, so one multi-megabyte line - a server reply
      # carrying a message body - made the buffer, and the stored row,
      # that large. Sliced as bytes; to_s scrubs a split character.
      def fit(line)
        return line if line.bytesize < @max_bytes

        note = "... (#{line.bytesize} bytes)"
        "#{line.byteslice(0, [ @max_bytes - 1 - note.bytesize, 0 ].max)}#{note}".byteslice(0, [ @max_bytes - 1, 0 ].max)
      end

      # Byte-wise: the line may hold invalid UTF-8 (to_s scrubs at flush
      # time), which a character regex would refuse to scan. NEL and the
      # Unicode line and paragraph separators (matched as their UTF-8
      # bytes) break a line in a log viewer or a terminal just as CR and
      # LF do, and an SMTPUTF8 path or a mailbox name may carry them.
      LINE_BREAK = /\r|\n|\xC2\x85|\xE2\x80[\xA8\xA9]/n
      LINE_BREAK_ESCAPES = {
        "\r".b => "\\r", "\n".b => "\\n", "\xC2\x85".b => "\\u0085",
        "\xE2\x80\xA8".b => "\\u2028", "\xE2\x80\xA9".b => "\\u2029"
      }.freeze
      private_constant :LINE_BREAK, :LINE_BREAK_ESCAPES

      def flatten(text)
        bytes = text.to_s.b
        return text.to_s unless bytes.match?(LINE_BREAK)

        bytes.gsub(LINE_BREAK, LINE_BREAK_ESCAPES)
      end

      # The newest line always stays; fit has made sure it fits.
      def over_cap?
        @lines.size > @max_lines || (@bytes > @max_bytes && @lines.size > 1)
      end

      def drop_oldest
        dropped = @lines.shift
        @bytes -= dropped.bytesize + 1 if dropped
      end
    end
  end
end
