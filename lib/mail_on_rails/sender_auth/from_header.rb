# frozen_string_literal: true

require_relative "../header_field"
require_relative "../idn"

module MailOnRails
  module SenderAuth
    # Extracts the visible From: header domain - DMARC's subject - from raw
    # message data. Replaces the mail gem's parser for this one job: the
    # gem is not Ractor-safe (class variables in Mail::Message), and
    # sessions run inside worker Ractors.
    #
    # The contract matches the previous implementation: nil whenever the
    # header is absent, unparseable, or holds anything other than exactly
    # one mailbox (DMARC has no defined verdict there, and nil makes the
    # DMARC evaluator return permerror). This is deliberately a small
    # RFC 5322 subset - quoted strings, comments, one angle-addr, an
    # obsolete route - that bails to nil on anything exotic rather than
    # guessing.
    module FromHeader
      module_function

      # The field is found the way the Mail gem finds it (see HeaderField):
      # a narrower match here would let "From\v: ceo@bank" through the
      # single-From gate unseen and onto the reader's screen.
      FROM = HeaderField.matcher("from")

      # The From domain as a hostname - lowercase ASCII, A-labels for an
      # internationalized name, no trailing dot - or nil. That is the name
      # DNS is asked about, so DMARC is evaluated for what resolves.
      #
      # nil, exactly, when:
      #   - the message opens with the empty line, or has no From field;
      #   - it has more than one From field (under any spelling of the
      #     name HeaderField reads as From);
      #   - the one From holds no mailbox, more than one, group syntax, or
      #     unbalanced quotes, comments or angle brackets;
      #   - the addr-spec contains "=?" anywhere (an encoded-word; the Mail
      #     gem decodes one even there, so "ceo@=?utf-8?q?bank.test?="
      #     displays as ceo@bank.test);
      #   - the domain, after comments are removed (inside an angle-addr
      #     too: "<ceo@bank.test(x)>" is bank.test) and after IDNA, is not
      #     hostname syntax (Idn.hostname?): a domain-literal, a single
      #     label, an all-numeric last label, a trailing dot, a space or
      #     NBSP, a control or 8-bit byte that IDNA does not map away, a
      #     label over 63 octets, an underscore.
      #
      # Characters IDNA maps are mapped: "BANK.test", fullwidth letters
      # and a zero-width space inside "bank.test" all come back as
      # "bank.test", since that is the domain a reader sees.
      #
      # Read as bytes whatever the encoding of +data+: nothing in the
      # message makes this raise.
      def domain(data)
        data = data.to_s
        fields = unfolded_headers(data.encoding == Encoding::BINARY ? data : data.b)
        from = fields.select { |f| f.match?(FROM) }
        return nil unless from.size == 1

        mailboxes = split_mailboxes(from.first.sub(FROM, ""))
        return nil unless mailboxes&.size == 1

        mailbox_domain(mailboxes.first)
      end

      # Every addr-spec in the named header, lowercased - the MSA
      # from-alignment check's view of who the message claims to be
      # from. nil when the header is absent; an unparseable header or
      # mailbox yields a nil entry (never silently dropped - the caller
      # must treat "cannot parse" as "cannot authorize").
      def addresses(data, field: "from")
        pattern = HeaderField.matcher(field)
        fields = unfolded_headers(data).select { |f| f.match?(pattern) }
        return nil if fields.empty?

        fields.flat_map do |header|
          mailboxes = split_mailboxes(header.sub(pattern, ""))
          next [ nil ] unless mailboxes&.any?

          mailboxes.map { |mailbox| addr_spec(mailbox)&.downcase }
        end
      end

      BARE_LF = /(?<!\r)\n/

      # The header fields, each unfolded into one string, in the encoding
      # the message came in. The header block is HeaderField's - the one
      # every scanner and the size cap at the SMTP edge share - so a
      # message that opens with the empty line has no fields and no From:
      # cutting at the first CRLF CRLF instead read everything behind a
      # leading blank line as header, megabytes the cap had measured as
      # zero. Bare-LF input is tolerated as before.
      def unfolded_headers(data)
        data = data.to_s
        encoding = data.encoding
        bytes = encoding == Encoding::BINARY ? data : data.b
        bytes = bytes.gsub(BARE_LF, "\r\n") if bytes.match?(BARE_LF)
        HeaderField.fields(bytes).map { |field| field.gsub("\r\n", "").force_encoding(encoding) }
      end

      # Splits a mailbox-list on top-level commas, tracking quoted
      # strings, nested comments, and angle brackets. Returns nil on
      # unbalanced input or group syntax (a top-level colon/semicolon -
      # groups are not valid in From, and DMARC has no verdict for them).
      def split_mailboxes(body)
        parts = [ +"" ]
        quoted = false
        escaped = false
        comment = 0
        angle = 0

        body.each_char do |ch|
          if escaped
            escaped = false
          elsif quoted
            case ch
            when "\\" then escaped = true
            when '"' then quoted = false
            end
          else
            case ch
            when '"' then quoted = true unless comment.positive?
            when "(" then comment += 1
            when ")"
              comment -= 1
              return nil if comment.negative?
            when "<" then angle += 1 if comment.zero?
            when ">"
              if comment.zero?
                angle -= 1
                return nil if angle.negative?
              end
            when ","
              if comment.zero? && angle.zero?
                parts << +""
                next
              end
            when ":", ";"
              return nil if comment.zero? && angle.zero?
            end
          end
          parts.last << ch
        end
        return nil if quoted || comment.positive? || angle.positive?

        parts.map(&:strip).reject(&:empty?)
      end

      # The mailbox's domain held to hostname syntax, as A-labels. The
      # test used to be "no whitespace or specials", which let through
      # names that are no domain at all - "bank.test(x)",
      # "=?utf-8?q?bank.test?=" - for which DMARC finds no policy while
      # the Mail gem strips or decodes them into the real bank.test for
      # the reader. Comments go first, inside an angle-addr as well (the
      # gem strips them there too), so one cannot carry a second @.
      def mailbox_domain(mailbox)
        spec = addr_spec(mailbox)
        domain = spec && domain_part(strip_comments(spec).strip)
        domain && !domain.end_with?(".") ? Idn.hostname(domain) : nil
      end

      # The addr-spec: the content of the single top-level angle-addr if
      # present (minus any obsolete route), otherwise the mailbox with
      # comments stripped. nil for one that carries an encoded-word: RFC
      # 2047 section 5 forbids it there, and a reader that decodes it
      # anyway shows a different address from the one checked here.
      def addr_spec(mailbox)
        content = angle_contents(mailbox)
        return nil if content == :invalid

        spec = (content || strip_comments(mailbox)).strip
        return nil if spec.include?("=?")

        spec = strip_route(spec)
        spec&.empty? ? nil : spec
      end

      # nil when no angle-addr; :invalid when more than one.
      def angle_contents(mailbox)
        contents = []
        quoted = false
        escaped = false
        comment = 0
        depth = 0

        mailbox.each_char do |ch|
          if escaped
            escaped = false
          elsif quoted
            case ch
            when "\\" then escaped = true
            when '"' then quoted = false
            end
          else
            case ch
            when '"' then quoted = true unless comment.positive?
            when "(" then comment += 1
            when ")" then comment -= 1
            when "<"
              if comment.zero?
                return :invalid if depth.positive? # nested angles

                depth = 1
                contents << +""
                next
              end
            when ">"
              if comment.zero?
                depth = 0
                next
              end
            end
          end
          contents.last << ch if depth.positive? && contents.any?
        end
        return :invalid if contents.size > 1

        contents.first
      end

      # RFC 5322 obs-route: "<@relay1,@relay2:user@example.com>". A colon
      # is only valid as a route terminator (or inside a quoted local
      # part), so a route-less spec containing one is malformed.
      def strip_route(spec)
        return spec unless spec.start_with?("@")

        route, found, rest = spec.partition(":")
        found.empty? || route.include?('"') ? nil : rest.strip
      end

      def strip_comments(str)
        out = +""
        quoted = false
        escaped = false
        comment = 0

        str.each_char do |ch|
          if escaped
            escaped = false
          elsif quoted
            case ch
            when "\\" then escaped = true
            when '"' then quoted = false
            end
          else
            case ch
            when '"' then quoted = true unless comment.positive?
            when "("
              comment += 1
              next
            when ")"
              comment -= 1
              next
            end
          end
          out << ch if comment.zero?
        end
        out
      end

      # The text after the last @ that is outside the (possibly quoted)
      # local part.
      def domain_part(spec)
        at = nil
        quoted = false
        escaped = false
        spec.each_char.with_index do |ch, i|
          if escaped
            escaped = false
          elsif quoted
            case ch
            when "\\" then escaped = true
            when '"' then quoted = false
            end
          else
            case ch
            when '"' then quoted = true
            when "@" then at = i
            end
          end
        end
        at && spec[(at + 1)..]
      end
    end
  end
end
