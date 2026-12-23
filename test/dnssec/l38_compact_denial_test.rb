# frozen_string_literal: true

require "test_helper"
require "signer"

# Audit 2026-12-22, DNSSEC Info (reviewer F6): what the large online
# signers send for a nonexistent name, and RFC 9824's NXDOMAIN form of it,
# which was :bogus - a deferral of all mail to an MX host whose TLSA
# lookup is answered that way.
#
# example.test. signs these on the fly, any owner, real signatures.
class L38CompactDenialTest < Minitest::Test
  SIGNED_AT = Time.utc(2026, 8, 1)
  EXPIRES_AT = Time.utc(2026, 9, 1)
  NOW = Time.utc(2026, 8, 15)
  NXDOMAIN = Dnsruby::RCode.NXDOMAIN

  ROOT = TestZone.new(".", algorithm: TestZone::ALG_RSASHA256)
  TEST = TestZone.new("test.", algorithm: TestZone::ALG_ECDSAP256)
  EXAMPLE = TestZone.new("example.test.", algorithm: TestZone::ALG_ED25519)
  QNAME = "_25._tcp.mail.example.test."

  def sign(rrset, zone)
    zone.sign(rrset, signed_at: SIGNED_AT, expires_at: EXPIRES_AT)
  end

  def soa
    sign(TestZone.rrset(Dnsruby::RR.create("example.test. 300 IN SOA ns.example.test. h.example.test. 1 300 300 300 300")),
         EXAMPLE)
  end

  def nsec(owner, successor, types, zone: EXAMPLE)
    sign(TestZone.rrset(Dnsruby::RR.create("#{owner} 300 IN NSEC #{successor} #{types}")), zone)
  end

  def unsigned_nsec(owner, successor, types)
    TestZone.rrset(Dnsruby::RR.create("#{owner} 300 IN NSEC #{successor} #{types}"))
  end

  def resolve(qtype: "TLSA", rcode: Dnsruby::RCode.NOERROR, authority:)
    transport = FakeTransport.new
    span = { signed_at: SIGNED_AT, expires_at: EXPIRES_AT }
    transport.add DnsResponse.build(".", "DNSKEY", answer: [ ROOT.dnskey_rrset(**span) ])
    transport.add DnsResponse.build("test.", "DNSKEY", answer: [ TEST.dnskey_rrset(**span) ])
    transport.add DnsResponse.build("example.test.", "DNSKEY", answer: [ EXAMPLE.dnskey_rrset(**span) ])
    transport.add DnsResponse.build("test.", "DS", answer: [ sign(TestZone.rrset(TEST.ds), ROOT) ])
    transport.add DnsResponse.build("example.test.", "DS", answer: [ sign(TestZone.rrset(EXAMPLE.ds), TEST) ])
    transport.add DnsResponse.build(QNAME, qtype, rcode: rcode, authority: authority)

    answer = MailOnRails::Dnssec::Resolver.new(
      transport: transport, trust_anchors: { "." => [ ROOT.ds ] }, now: -> { NOW }
    ).resolve(QNAME, qtype)
    [ answer.status, answer.proof ]
  end

  # ----- the four shapes of the reviewer's t08 --------------------------

  test "a black lie under NOERROR (owner = qname, next = \\000.qname) is a secure no-data" do
    assert_equal %i[secure no_data], resolve(authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC") ])
  end

  test "RFC 9824 compact denial under NOERROR, NXNAME in the bitmap, is a secure no-data" do
    assert_equal %i[secure no_data], resolve(authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC TYPE128") ])
  end

  test "the all-but-qtype bitmap for a name that lacks the type is a secure no-data" do
    assert_equal %i[secure no_data],
                 resolve(authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "A MX TXT AAAA RRSIG NSEC") ])
  end

  test "RFC 9824 with the rcode restored to NXDOMAIN is the same verdict, not :bogus" do
    compact = [ soa, nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC TYPE128") ]

    assert_equal %i[secure no_data], resolve(rcode: NXDOMAIN, authority: compact)
    # The rcode is not signed: it must not be able to change the answer.
    assert_equal resolve(authority: compact), resolve(rcode: NXDOMAIN, authority: compact)
    assert_equal %i[secure no_data], resolve(qtype: "MX", rcode: NXDOMAIN, authority: compact)
  end

  # ----- and what NXDOMAIN still does not get ---------------------------

  test "NXDOMAIN with the NSEC of a name that exists stays :bogus" do
    assert_equal :bogus, resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC") ]).first
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "A MX RRSIG NSEC") ]).first
  end

  test "NXNAME beside the queried type, or beside CNAME, proves nothing" do
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "TLSA RRSIG NSEC TYPE128") ]).first
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "CNAME RRSIG NSEC TYPE128") ]).first
  end

  test "an NXNAME record that is unsigned, signed by another zone, or about another name proves nothing" do
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, unsigned_nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC TYPE128") ]).first
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "RRSIG NSEC TYPE128", zone: TEST) ]).first

    sibling = "_26._tcp.mail.example.test."
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(sibling, "\\000.#{sibling}", "RRSIG NSEC TYPE128") ]).first
  end

  test "an NXNAME record at a delegation does not deny what lies in the child" do
    assert_equal :bogus,
                 resolve(rcode: NXDOMAIN, authority: [ soa, nsec(QNAME, "\\000.#{QNAME}", "NS RRSIG NSEC TYPE128") ]).first
  end

  test "a white lie with only the covering NSEC (RFC 4470, no wildcard proof) is still :bogus" do
    cover = nsec("_24\\255._tcp.mail.example.test.", "\\000.#{QNAME}", "RRSIG NSEC")
    assert_equal :bogus, resolve(rcode: NXDOMAIN, authority: [ soa, cover ]).first
  end

  test "the prover on its own: NXNAME required, then exactly the no-data test" do
    proof = MailOnRails::Dnssec::NsecProof
    record = ->(types) { Dnsruby::RR.create("#{QNAME} 300 IN NSEC \\000.#{QNAME} #{types}") }

    assert_equal :no_data, proof.compact_name_error(QNAME, Dnsruby::Types.TLSA, [ record.call("RRSIG NSEC TYPE128") ]).proof
    assert_nil proof.compact_name_error(QNAME, Dnsruby::Types.TLSA, [ record.call("RRSIG NSEC") ])
    assert_nil proof.compact_name_error(QNAME, Dnsruby::Types.TLSA, [ record.call("TLSA RRSIG NSEC TYPE128") ])
    assert_nil proof.compact_name_error(QNAME, Dnsruby::Types.TLSA, [])
    assert_nil proof.compact_name_error("other.example.test.", Dnsruby::Types.TLSA, [ record.call("RRSIG NSEC TYPE128") ])
  end
end
