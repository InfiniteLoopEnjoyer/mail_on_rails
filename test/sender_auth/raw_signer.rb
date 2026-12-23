# frozen_string_literal: true

require "openssl"

# A DKIM signer small enough to read in one go, for tests that need a
# signature the dkim gem will not produce (a chosen h= list, several
# signatures under different domains, a body the gem would be slow on).
# rsa-sha256, relaxed/relaxed, written from RFC 6376 and sharing no code
# with the verifier under test.
module RawSigner
  module_function

  # Returns +message+ (CRLF, with an empty line) with one DKIM-Signature
  # prepended. +h+ is the h= list as it should appear, repeats included.
  # +canonical_body+ spares a test with a huge body the line-by-line
  # canonicalization below.
  def sign(message, domain:, selector:, key:, h: %w[from to subject date], canonical_body: nil)
    head, body = message.split("\r\n\r\n", 2)
    fields = head.split(/\r\n(?![ \t])/)
    bh = [ OpenSSL::Digest::SHA256.digest(canonical_body || relaxed_body(body.to_s)) ].pack("m0")
    signature = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=#{domain}; s=#{selector}; " \
                "h=#{h.join(":")}; bh=#{bh}; b="

    remaining = fields.dup
    data = h.map do |name|
      at = remaining.rindex { |field| field.split(":", 2).first.strip.casecmp?(name.strip) }
      at ? relaxed_header(remaining.delete_at(at)) : ""
    end.join
    data << relaxed_header(signature).chomp("\r\n")

    b = [ key.sign(OpenSSL::Digest.new("SHA256"), data) ].pack("m0")
    "#{signature}#{b}\r\n#{message}"
  end

  def key_record(key)
    "v=DKIM1; k=rsa; p=#{[ key.public_to_der ].pack("m0")}"
  end

  def relaxed_header(field)
    name, value = field.split(":", 2)
    "#{name.strip.downcase}:#{value.gsub(/\r\n(?=[ \t])/, "").gsub(/[ \t]+/, " ").strip}\r\n"
  end

  def relaxed_body(body)
    lines = body.split("\r\n", -1).map { |line| line.gsub(/[ \t]+/, " ").sub(/ \z/, "") }
    lines.pop while lines.any? && lines.last.empty?
    lines.empty? ? "" : lines.join("\r\n") + "\r\n"
  end
end
