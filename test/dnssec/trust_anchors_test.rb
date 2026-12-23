# frozen_string_literal: true

require "test_helper"

# Audit 2026-12-22, DNSSEC Info (reviewer F8): the root anchors are the
# one thing the validator takes on faith, so the set is pinned here. An
# anchor added, dropped or altered in trust_anchors.rb has to be repeated
# in this file, against IANA's root-anchors.xml, to go through.
#
# Expected to change once: KSK-2017 (20326) comes off the list when the
# root zone publishes it with the REVOKE bit.
class TrustAnchorsTest < Minitest::Test
  TrustAnchors = MailOnRails::Dnssec::TrustAnchors

  # key tag => [ algorithm, digest type, digest ] as IANA publishes them.
  ROOT = {
    20326 => [ 8, 2, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D" ],
    38696 => [ 8, 2, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16" ]
  }.freeze

  def published(record)
    [ record.algorithm.code, record.digest_type.code, record.digest.upcase ]
  end

  test "the root anchors are exactly the pinned set" do
    anchors = TrustAnchors.root

    assert_equal ROOT.keys.sort, anchors.map(&:key_tag).sort
    anchors.each do |record|
      assert_equal ".", record.name.to_s(true)
      assert_equal Dnsruby::Types.DS, record.type
      assert_equal ROOT.fetch(record.key_tag), published(record), "anchor #{record.key_tag}"
    end
  end

  test "the list holds nothing that does not parse into one of them" do
    assert_equal ROOT.size, TrustAnchors::ROOT_DS.size
    assert TrustAnchors::ROOT_DS.frozen?
    TrustAnchors::ROOT_DS.each { |line| assert_match(/\A\. \d+ IN DS (20326|38696) 8 2 \h{64}\z/, line) }
  end

  test "the resolver's default trust is the root and nothing else" do
    default = TrustAnchors.default

    assert_equal [ "." ], default.keys
    assert_equal ROOT.keys.sort, default["."].map(&:key_tag).sort
  end
end
