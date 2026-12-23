# frozen_string_literal: true

require "test_helper"
require "mail_on_rails/sender_auth"
require "fake_resolver"
require "rbconfig"
require "timeout"

# Audit 2026-12-22 L28: the p= of a DKIM key record is the sender's bytes.
# An encrypted private key there made OpenSSL prompt "Enter PEM pass
# phrase:" - and, with a terminal attached, wait for the answer on the
# session thread.
class L28DkimKeyPassphraseTest < Minitest::Test
  ENCRYPTED = OpenSSL::PKey::RSA.new(2048).private_to_der(OpenSSL::Cipher.new("aes-128-cbc"), "secret")
  MESSAGE = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=evil.test; s=s; h=from; " \
            "bh=#{[ OpenSSL::Digest::SHA256.digest("b\r\n") ].pack("m0")}; b=#{[ "x" * 256 ].pack("m0")}\r\n" \
            "From: a@evil.test\r\n\r\nb\r\n".freeze

  def record(der) = "v=DKIM1; k=rsa; p=#{[ der ].pack("m0")}"

  test "an encrypted private key as the key record is permerror" do
    resolver = FakeResolver.new(txt: { "s._domainkey.evil.test" => [ record(ENCRYPTED) ] })
    result = MailOnRails::SenderAuth::Dkim.new(resolver).verify(MESSAGE).first

    assert_equal :permerror, result[:result]
    assert_match(/key error/, result[:detail])
  end

  test "an unencrypted private key is still read (and fails as the wrong key, not as an error)" do
    plain = OpenSSL::PKey::RSA.new(2048).private_to_der
    resolver = FakeResolver.new(txt: { "s._domainkey.evil.test" => [ record(plain) ] })

    assert_equal :fail, MailOnRails::SenderAuth::Dkim.new(resolver).verify(MESSAGE).first[:result]
  end

  # The prompt only blocks with a terminal, so the verifier runs in a
  # child that has one.
  test "with a terminal attached there is no prompt and no wait" do
    begin
      require "pty"
    rescue LoadError
      skip "no pty on this platform"
    end

    script = <<~RUBY
      require "mail_on_rails/sender_auth"
      require "fake_resolver"
      resolver = FakeResolver.new(txt: { "s._domainkey.evil.test" => [ #{record(ENCRYPTED).inspect} ] })
      result = MailOnRails::SenderAuth::Dkim.new(resolver).verify(#{MESSAGE.inspect}).first
      puts "verdict=\#{result[:result]}"
    RUBY
    lib = File.expand_path("../../lib", __dir__)
    support = File.expand_path("../support", __dir__)

    output = +""
    PTY.spawn(RbConfig.ruby, "-I#{lib}", "-I#{support}", "-e", script) do |reader, _writer, pid|
      Timeout.timeout(20) do
        loop { output << reader.readpartial(4096) }
      rescue EOFError, Errno::EIO
        nil # the child closed its side: it is done
      end
    rescue Timeout::Error
      Process.kill("KILL", pid)
      flunk "the verifier is waiting on the terminal: #{output.inspect}"
    ensure
      Process.wait(pid) rescue nil
    end

    assert_match(/verdict=permerror/, output)
    refute_match(/pass ?phrase/i, output)
  end
end
