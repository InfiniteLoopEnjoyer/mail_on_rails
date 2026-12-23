# frozen_string_literal: true

require_relative "test_helper"
require "mail_on_rails/mime_limits"

# Known-open item closed with the 2026-12-22 audit: MimeLimits read lines
# on LF only, so a structure whose lines end in a lone CR measured as no
# structure at all. The measure must never see less than a parser that
# takes a lone CR for a line break would.
class MimeLimitsLoneCrTest < Minitest::Test
  Limits = MailOnRails::MimeLimits
  HEADERS = "From: x@remote.test\r\nTo: a@example.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n"

  def nested(depth, eol)
    raw = +"#{HEADERS}Content-Type: multipart/mixed; boundary=b0#{eol}#{eol}"
    depth.times { |i| raw << "--b#{i}#{eol}Content-Type: multipart/mixed; boundary=b#{i + 1}#{eol}#{eol}" }
    raw << "--b#{depth}#{eol}Content-Type: text/plain#{eol}#{eol}hello#{eol}--b#{depth}--#{eol}"
    depth.times { |i| raw << "--b#{depth - 1 - i}--#{eol}" }
    raw
  end

  test "a nest delimited by lone CRs measures the same as one delimited by CRLF" do
    [ 1, 3, Limits::MAX_DEPTH - 1 ].each do |depth|
      crlf = Limits.measure(nested(depth, "\r\n"))
      cr = Limits.measure(nested(depth, "\r"))

      assert_equal [ crlf.depth, crlf.parts ], [ cr.depth, cr.parts ], "depth #{depth}"
    end
  end

  test "a lone-CR nest past the cap is too complex" do
    assert Limits.too_complex?(nested(Limits::MAX_DEPTH, "\r"))
    assert Limits.too_complex?(nested(5_000, "\r"))
  end

  test "more lone-CR parts than the cap is too complex" do
    raw = +"#{HEADERS}Content-Type: multipart/mixed; boundary=b0\r\n\r\n"
    (Limits::MAX_PARTS + 1).times { raw << "--b0\rContent-Type: text/plain\r\rhi\r" }

    assert Limits.too_complex?(raw)
  end

  test "a boundary declared after a lone CR inside a CRLF message is seen" do
    raw = "#{HEADERS}X-Filler: y\rContent-Type: multipart/mixed; boundary=outer\r\n\r\n" \
          "preamble\r--outer\rContent-Type: text/plain\r\rhi\r--outer--\r\n"

    measured = Limits.measure(raw)

    assert_equal [ 1, 1 ], [ measured.depth, measured.parts ]
  end

  test "ordinary CRLF and bare-LF messages measure as before" do
    [ "\r\n", "\n" ].each do |eol|
      measured = Limits.measure(nested(3, eol))

      assert_equal [ 4, 4 ], [ measured.depth, measured.parts ], eol.inspect
    end
  end

  test "a delimiter line with stray CRs before its line break still matches" do
    raw = "#{HEADERS}Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\r\n"

    assert_equal [ 1, 1 ], Limits.measure(raw).then { |m| [ m.depth, m.parts ] }
  end
end
