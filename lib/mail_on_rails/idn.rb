# frozen_string_literal: true

module MailOnRails
  # IDNA conversion for internationalized domain names (SMTPUTF8 / RFC
  # 6531 envelopes may carry U-labels; DNS wants A-labels/punycode).
  # Degrades gracefully: without the simpleidn gem, or for a name that
  # will not convert, the input comes back unchanged - the DNS lookup
  # then simply finds nothing, which every caller already handles.
  module Idn
    # Hostname syntax, RFC 1123 2.1 as RFC 5321 4.1.2 uses it: two or
    # more labels of letters, digits and inner hyphens, 63 octets each at
    # most; the last one not all digits (RFC 3696 section 2 - that would
    # be an address); one trailing dot tolerated.
    LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    HOSTNAME = /\A(?:#{LABEL}\.)+(?![0-9]+\.?\z)#{LABEL}\.?\z/i
    MAX_HOSTNAME = 253 # RFC 1035 2.3.4 leaves this many octets for the text form

    module_function

    def to_ascii(name)
      text = name.to_s
      return text if text.ascii_only?

      require "simpleidn"
      SimpleIDN.to_ascii(text.dup.force_encoding(Encoding::UTF_8))
    rescue StandardError
      text
    end

    # Is +name+ a hostname as written: ASCII, LDH labels, nothing else?
    # A DNS name can be any bytes, and so can whatever a client puts after
    # an @ - a PTR target with a line feed in it, a From domain with a
    # comment or an encoded-word. This is the test for "a name that may be
    # looked up, logged and shown". A-labels (xn--) pass; a U-label does
    # not until it has been through to_ascii - see hostname.
    def hostname?(name)
      text = name.to_s
      text.ascii_only? && text.bytesize <= MAX_HOSTNAME + 1 &&
        text.delete_suffix(".").bytesize <= MAX_HOSTNAME && text.match?(HOSTNAME)
    end

    # +name+ as the hostname DNS would be asked for: converted to
    # A-labels, lowercased, without a trailing dot. nil when what comes
    # out is not hostname syntax, which includes every name that will not
    # convert.
    def hostname(name)
      ascii = to_ascii(name).downcase.delete_suffix(".")
      ascii if hostname?(ascii)
    end
  end
end
