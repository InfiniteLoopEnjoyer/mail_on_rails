# frozen_string_literal: true

require_relative "test_helper"
require "mail"
require "mail_on_rails/header_field"

# Audit 2026-12-22 M4: a field-count cap for the SMTP edge, next to its
# byte cap. The number is the Mail gem's: past it the gem stops reading
# and the raw-byte scanners do not.
class M4HeaderFieldCountTest < Minitest::Test
  HeaderField = MailOnRails::HeaderField

  test "MAX_FIELDS is what the installed Mail gem reads" do
    assert_equal Mail::Header.maximum_amount, HeaderField::MAX_FIELDS
    assert_equal 1000, HeaderField::MAX_FIELDS
  end

  test "the Mail gem ignores every field past MAX_FIELDS" do
    header = "X-Pad: 1\r\n" * HeaderField::MAX_FIELDS
    mail = Mail.new("#{header}From: late@example.test\r\n\r\nbody\r\n")

    assert_nil mail.from, "the gem read past its own limit: revisit MAX_FIELDS"
    assert_equal HeaderField::MAX_FIELDS + 1, HeaderField.count("#{header}From: late@example.test\r\n\r\nbody\r\n")
  end

  test "count is the number of fields, a folded field counting once" do
    assert_equal 0, HeaderField.count("")
    assert_equal 0, HeaderField.count("\r\nFrom: a@b.test\r\n\r\n")
    assert_equal 1, HeaderField.count("From: a@b.test")
    assert_equal 1, HeaderField.count("From: a@b.test\r\n")
    assert_equal 2, HeaderField.count("From: a@b.test\r\nSubject: x\r\n y\r\n\tz\r\n\r\nNot: a field\r\n")
    assert_equal 3, HeaderField.count("a:\r\nno colon\r\nb:\r\n\r\n")
  end

  test "count agrees with fields on a header at the cap and one over" do
    at = "#{"x:\r\n" * HeaderField::MAX_FIELDS}\r\nbody"
    over = "x:\r\n#{at}"

    assert_equal HeaderField::MAX_FIELDS, HeaderField.count(at)
    assert_equal HeaderField.fields(over).size, HeaderField.count(over)
    assert_operator HeaderField.count(over), :>, HeaderField::MAX_FIELDS
  end
end
