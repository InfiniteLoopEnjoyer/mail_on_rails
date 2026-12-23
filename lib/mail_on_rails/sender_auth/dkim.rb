# frozen_string_literal: true

require "openssl"
require_relative "dns"
require_relative "dmarc"
require_relative "deadline"
require_relative "raw_message"

module MailOnRails
  module SenderAuth
    # DKIM verifier (RFC 6376, plus RFC 8463 ed25519): checks each
    # DKIM-Signature header against the signer's public key in DNS.
    # Returns one result per signature:
    #
    #   { result:, domain:, selector:, detail: }
    #
    #   :pass      - signature and body hash verify against the DNS key
    #   :fail      - crypto mismatch (altered message) or expired signature
    #   :permerror - unusable signature or key (malformed, revoked, ...)
    #   :temperror - DNS lookup failed transiently
    class Dkim
      MAX_SIGNATURES = 5 # bound work a hostile message can demand
      # The most header fields one signature may name in h=. Signers list
      # a dozen or two (twice that when they oversign), and RFC 6376 sets
      # no limit - so a signature could name a hundred thousand, each one
      # a lookup and a canonicalized copy. 128 is several times anything
      # seen in real mail.
      MAX_SIGNED_HEADERS = 128
      # RFC 8301 section 3.2: verifiers MUST NOT accept RSA keys shorter
      # than 1024 bits - 512-bit moduli have been factored for years, and
      # a forged signature under such a key would still pass DMARC.
      MIN_RSA_BITS = 1024

      class Unusable < StandardError; end

      # +deadline+ (a Deadline) is consulted before each signature; pass
      # the resolver through Deadline#guard as well to have it consulted
      # before each key lookup.
      def initialize(resolver, deadline: nil)
        @resolver = resolver
        @deadline = deadline
      end

      # +raw+ is the message, or a RawMessage shared with the other
      # verifiers. Results come back in header order whatever +prefer+ is:
      # the From domain, whose own signatures are then verified first (see
      # evaluation_order).
      def verify(raw, prefer: nil)
        message = RawMessage.wrap(raw)
        signatures = message.indices("dkim-signature").first(MAX_SIGNATURES)
        tags = signatures.to_h { |i| [ i, parse_tags(message.headers[i].split(":", 2).last) ] }

        results = evaluation_order(signatures, tags, prefer).to_h do |i|
          [ i, verify_signature(message, i, tags[i]) ]
        end
        signatures.map { |i| results[i] }
      end

      private

      # Signatures that could align with the From domain first. Under a
      # deadline the ones that are not reached read temperror, and DMARC
      # counts a temperror on a domain that could have aligned as "might
      # have passed" (its transient_alignment_loss?). In header order a
      # spoofer would put signatures of its own domain, served by a slow
      # nameserver, in front of a worthless one naming the victim, and
      # turn p=reject into a temperror. This way a signature under the
      # From domain is only ever out of time on that domain's own DNS.
      def evaluation_order(signatures, tags, prefer)
        return signatures if prefer.to_s.empty?

        organization = Dmarc.org_domain(prefer)
        signatures.partition { |i| Dmarc.org_domain(tags[i]["d"].to_s) == organization }.flatten
      end

      def verify_signature(message, sig_index, tags)
        result = { domain: tags["d"].to_s.downcase, selector: tags["s"].to_s.downcase }

        begin
          @deadline&.check!
          validate_signature_tags(tags)
          digest, key_type = algorithm(tags["a"])
          header_canon, body_canon = (tags["c"] || "simple/simple").downcase.split("/", 2)
          body_canon ||= "simple"

          unless body_hash(message, body_canon, digest) == tags["bh"].gsub(/\s/, "")
            return result.merge(result: :fail, detail: "body hash mismatch")
          end

          data = signed_header_data(message, sig_index, tags["h"], header_canon)
          key = public_key(tags, key_type, digest)
          signature = decode64(tags["b"], "b")

          verified =
            if key_type == "ed25519"
              key.verify(nil, signature, digest.digest(data)) # RFC 8463: Ed25519 signs the header digest
            else
              key.verify(digest.new, signature, data)
            end
          verified ? result.merge(result: :pass) : result.merge(result: :fail, detail: "signature mismatch")
        rescue Unusable => e
          result.merge(result: :permerror, detail: e.message)
        rescue Deadline::Expired
          result.merge(result: :temperror, detail: "verification deadline exceeded")
        rescue Dns::TempError
          result.merge(result: :temperror, detail: "DNS failure fetching key")
        rescue OpenSSL::PKey::PKeyError, OpenSSL::OpenSSLError => e
          result.merge(result: :permerror, detail: "key error: #{e.class}")
        end
      end

      # -- tag parsing ---------------------------------------------------------

      def parse_tags(value)
        value.to_s.split(";").each_with_object({}) do |pair, tags|
          name, val = pair.split("=", 2)
          next unless val

          tags[name.strip.downcase] ||= val.gsub(/\r\n[ \t]+/, " ").strip
        end
      end

      def validate_signature_tags(tags)
        raise Unusable, "unsupported version" unless tags["v"] == "1"

        %w[a b bh d h s].each do |required|
          raise Unusable, "missing #{required}= tag" if tags[required].to_s.empty?
        end

        raise Unusable, "From not signed" unless signed_names(tags["h"]).include?("from")

        # RFC 6376 8.2: l= leaves everything past the hashed prefix
        # unsigned - an attacker appends a phishing MIME part and the
        # signature (and DMARC) still pass. Refuse the construction
        # outright, as Gmail and other large receivers now do.
        raise Unusable, "l= body truncation not accepted" if tags["l"]

        if tags["i"]
          i_domain = tags["i"].gsub(/\s/, "").split("@").last.to_s.downcase
          d = tags["d"].downcase
          unless i_domain == d || i_domain.end_with?(".#{d}")
            raise Unusable, "i= not within d= domain"
          end
        end

        if tags["x"] && tags["x"] =~ /\A\d+\z/ && Time.now.to_i > tags["x"].to_i
          raise Unusable, "signature expired"
        end
      end

      # The names in h=, lowercased, in the order given.
      def signed_names(h_tag)
        names = h_tag.downcase.split(":").map(&:strip)
        if names.size > MAX_SIGNED_HEADERS
          raise Unusable, "h= names more than #{MAX_SIGNED_HEADERS} header fields"
        end

        names
      end

      def algorithm(a_tag)
        case a_tag.to_s.downcase
        when "rsa-sha256" then [ OpenSSL::Digest::SHA256, "rsa" ]
        when "ed25519-sha256" then [ OpenSSL::Digest::SHA256, "ed25519" ]
        else raise Unusable, "unsupported algorithm #{a_tag}" # rsa-sha1 is historic (RFC 8301)
        end
      end

      def decode64(str, tag)
        str.gsub(/\s/, "").unpack1("m0") or raise Unusable, "empty #{tag}= tag"
      rescue ArgumentError
        raise Unusable, "invalid base64 in #{tag}= tag"
      end

      # -- body canonicalization -----------------------------------------------

      # bh= as this message's body gives it. The digest is the message's,
      # so five signatures and an ARC set hash the body once.
      def body_hash(message, mode, digest)
        [ message.body_digest(mode, digest) { |body| canonicalize_body(body, mode) } ].pack("m0")
      end

      # RFC 6376 3.4.3 / 3.4.4, on the body as one string. Never as an
      # array of lines: a body of twelve million empty lines is a legal
      # 24 MiB message, and one String per line of it was 1.8 GB.
      def canonicalize_body(body, mode)
        case mode
        when "simple"
          end_with_one_crlf(body, empty: "\r\n")
        when "relaxed"
          # Runs of WSP to one space, then no space at the end of a line
          # (after the squeeze there is at most one) or of the body.
          text = body.tr_s(" \t", " ")
          text.gsub!(" \r\n", "\r\n")
          text.chomp!(" ")
          end_with_one_crlf(text, empty: "")
        else
          raise Unusable, "unknown body canonicalization #{mode}"
        end
      end

      CRLF = "\r\n"
      CRLF_BLOCK = (CRLF * 4096).freeze

      # +text+ with the run of CRLFs that ends it reduced to one, or with
      # one added when it ends without; +empty+ when nothing else is left.
      # The run is measured a block at a time and then a pair at a time,
      # by comparison: a regexp anchored at the end is tried from every
      # CRLF of a body made of them.
      def end_with_one_crlf(text, empty:)
        keep = text.bytesize
        [ CRLF_BLOCK, CRLF ].each do |run|
          size = run.bytesize
          keep -= size while keep >= size && text.byteslice(keep - size, size) == run
        end

        if keep.zero? then empty
        elsif keep == text.bytesize then text + CRLF
        elsif keep + 2 == text.bytesize then text
        else text.byteslice(0, keep + 2)
        end
      end

      # -- header canonicalization ---------------------------------------------

      # Builds the signed data: each header named in h= (selected bottom-up
      # per RFC 6376 5.4.2), then the DKIM-Signature itself with b= emptied
      # and no trailing CRLF. Where each name occurs comes from the
      # message's one index: scanning the header again for every name made
      # this names x fields, hours of CPU inside the header size limit.
      def signed_header_data(message, sig_index, h_tag, mode)
        headers = message.headers
        cursors = {}

        data = +"".b
        signed_names(h_tag).each do |name|
          candidates = message.indices(name)
          cursor = cursors.fetch(name, candidates.size) - 1
          # The signature being verified is never one of its own signed
          # fields; it goes last, below.
          cursor -= 1 if cursor >= 0 && candidates[cursor] == sig_index
          cursors[name] = cursor
          data << canonicalize_header(headers[candidates[cursor]], mode) if cursor >= 0
        end

        stripped_sig = headers[sig_index].sub(/(\A|;)([\s]*b[ \t]*=)[^;]*/m, '\1\2')
        data << canonicalize_header(stripped_sig, mode).chomp("\r\n")
      end

      def canonicalize_header(line, mode)
        case mode
        when "simple"
          line + "\r\n"
        when "relaxed"
          name, value = line.split(":", 2)
          value = value.to_s.gsub(/\r\n(?=[ \t])/, "").gsub(/[ \t]+/, " ").strip
          # RFC 6376 3.4.2 deletes WSP before the colon and nothing else:
          # Ruby's strip also drops VT/FF/NUL on both sides, under which
          # "From\v:" and "\vFrom:" canonicalized to the signed "from:" -
          # a genuine signature then covered a From line no reader shows.
          name = name.gsub(/\r\n(?=[ \t])/, "").sub(/[ \t]+\z/, "")
          "#{name.downcase}:#{value}\r\n"
        else
          raise Unusable, "unknown header canonicalization #{mode}"
        end
      end

      # The name as HeaderField reads it for every scanner (RawMessage
      # indexes the fields under it). Selection is lenient;
      # canonicalize_header is not, so a header found under a loose
      # spelling only verifies if it was signed in that spelling.
      def header_name(line)
        HeaderField.name(line).to_s
      end

      # -- key retrieval ---------------------------------------------------------

      def public_key(tags, key_type, digest)
        records = @resolver.txt("#{tags["s"]}._domainkey.#{tags["d"]}")
        record = records.find { |r| r.include?("p=") }
        raise Unusable, "no key record" unless record

        key_tags = parse_tags(record)
        if key_tags["v"] && !key_tags["v"].casecmp?("DKIM1")
          raise Unusable, "unsupported key version"
        end
        unless (key_tags["k"] || "rsa").casecmp?(key_type)
          raise Unusable, "key type mismatch"
        end
        if key_tags["h"] && key_tags["h"].downcase.split(":").map(&:strip).none?("sha256")
          raise Unusable, "hash not acceptable to key"
        end
        if key_tags["t"].to_s.split(":").map(&:strip).include?("s") && tags["i"]
          i_domain = tags["i"].split("@").last.to_s.downcase
          raise Unusable, "strict key forbids i= subdomain" unless i_domain == tags["d"].downcase
        end

        material = key_tags["p"].to_s.gsub(/\s/, "")
        raise Unusable, "key revoked" if material.empty?

        der = decode64(material, "p")
        if key_type == "ed25519"
          OpenSSL::PKey.new_raw_public_key("ED25519", der)
        else
          # The empty passphrase is there to be wrong: the bytes are the
          # sender's, and an encrypted private key in them makes OpenSSL
          # ask the terminal for a passphrase - with one attached (a
          # foreground server) the session thread waits on the keyboard.
          key = OpenSSL::PKey.read(der, "")
          raise Unusable, "key type mismatch" unless key.is_a?(OpenSSL::PKey::RSA)
          raise Unusable, "RSA key too short (#{key.n.num_bits} bits)" if key.n.num_bits < MIN_RSA_BITS

          key
        end
      end
    end
  end
end
