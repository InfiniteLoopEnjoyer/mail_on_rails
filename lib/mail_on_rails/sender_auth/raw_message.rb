# frozen_string_literal: true

require_relative "../header_field"

module MailOnRails
  module SenderAuth
    # One message as the signature verifiers read it, taken apart once:
    # the header fields, where each name occurs, the body, and the body
    # digests already computed. DKIM (up to five signatures) and ARC (the
    # newest message signature) verify the same bytes; each of them
    # re-splitting the header, re-scanning it per signed name and
    # re-canonicalizing the body is what made the cost of a message the
    # product of its sizes instead of their sum.
    #
    # Everything here is bytes (BINARY): signatures are over octets, and a
    # header that is not valid UTF-8 must not raise out of a regexp.
    class RawMessage
      BARE_LF = /(?<!\r)\n/

      attr_reader :headers, :body

      def self.wrap(raw)
        raw.is_a?(self) ? raw : new(raw)
      end

      # The header block is HeaderField's - the one definition every
      # scanner shares - so a message that opens with the empty line has
      # no header fields here either.
      def initialize(raw)
        data = raw.to_s
        data = data.b unless data.encoding == Encoding::BINARY
        data = crlf(data)
        block = HeaderField.block(data)
        @headers = block.split(/\r\n(?![ \t])/)
        # Past the block and the empty line after it; nothing when the
        # message has no empty line.
        @body = data.byteslice((block.bytesize + 2)..) || "".b
        @body_digests = {}
      end

      # Indices into #headers of the fields called +name+, top to bottom.
      # Names are compared the way HeaderField reads them, ASCII
      # case-insensitively.
      def indices(name)
        index.fetch(name.to_s.b.downcase, EMPTY)
      end

      # The digest of the canonical body, computed once per
      # canonicalization and hash: the block returns the canonical form of
      # the body it is handed.
      def body_digest(canonicalization, digest)
        @body_digests[[ canonicalization, digest.name ]] ||= digest.digest(yield(@body))
      end

      private

      EMPTY = [].freeze

      # CRLF-canonical input, without copying a message that already is:
      # inbound mail arrives CRLF off the wire and the bodies are large.
      def crlf(raw)
        raw.match?(BARE_LF) ? raw.gsub(BARE_LF, "\r\n") : raw
      end

      # One pass over the header, whatever the signatures go on to ask.
      def index
        @index ||= @headers.each_with_index.with_object({}) do |(field, i), names|
          (names[HeaderField.name(field).to_s.downcase] ||= []) << i
        end
      end
    end
  end
end
