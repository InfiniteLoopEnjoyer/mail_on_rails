# frozen_string_literal: true

require_relative "test_helper"
require "fake_resolver"

# A cached MTA-STS policy is kept alive for as long as its domain keeps
# publishing it, and its expiry is not a moment an attacker can use
# (audit 2026-12-22 L37). Before: fetched_at was only ever set when the
# TXT id changed, so every policy lapsed exactly max_age after it was
# first seen, and at the next delivery a _mta-sts lookup that had been
# stripped or made to time out read as "no policy" - delivery then went
# to whatever MX the same attacker's DNS answer named.
class L37MtaStsRefreshTest < DbSuite::TestCase
  Policy = MailOnRails::MtaStsPolicy
  Dns = MailOnRails::SenderAuth::Dns
  Deliverer = MailOnRails::OutboundDeliverer

  class Txt
    def initialize(answer) = @answer = answer
    def txt(_name) = @answer.respond_to?(:call) ? @answer.call : @answer
  end

  TIMEOUT = Txt.new(-> { raise Dns::TempError, "timeout" })
  STRIPPED = Txt.new([])

  POLICY_BODY = "version: STSv1\nmode: enforce\nmx: mx.dest.test\nmax_age: 86400\n"

  def setup
    super
    ActiveJob::Base.logger = ActiveSupport::Logger.new(File::NULL)
  end

  def teardown
    MailOnRails::Settings.reset!
  end

  def cache!(domain: "dest.test", mode: "enforce", age: 2.hours, max_age: 86_400)
    Policy.create!(domain: domain, sts_id: "id1", mode: mode, max_age: max_age,
                   mx_patterns: [ "mx.dest.test" ], fetched_at: age.ago)
  end

  # Policy.fetch_policy_body for the block: +bodies+ maps a domain to the
  # body its policy host serves, or to an error to raise.
  def with_policy_hosts(bodies)
    singleton = Policy.singleton_class
    original = Policy.method(:fetch_policy_body)
    fetched = []
    singleton.define_method(:fetch_policy_body) do |domain|
      fetched << domain
      body = bodies.fetch(domain) { raise Policy::FetchError, "HTTP 404" }
      body.is_a?(Exception) ? raise(body) : body
    end
    yield fetched
  ensure
    singleton.define_method(:fetch_policy_body, original)
  end

  # --- expiry is not a downgrade window ----------------------------------

  test "an expired enforce policy plus a failed TXT lookup is no verdict, not no policy" do
    cache!(age: 25.hours)

    error = assert_raises(Policy::Unresolved) { Policy.lookup("dest.test", dns: TIMEOUT) }
    assert_match(/expired and the _mta-sts lookup failed \(timeout\)/, error.message)
  end

  test "the delivery defers instead of going out with no policy" do
    cache!(age: 25.hours)
    forged = Class.new(FakeResolver) do
      def txt(_name) = raise(Dns::TempError, "timeout")
      def mx_answer(_name) = Dns::Answer.new(records: [ [ 1, "mx.attacker.test" ] ], secure: false)
      def a(_name) = [ "198.41.0.4" ]
      def aaaa(_name) = []
    end
    deliverer = Deliverer.new(dns: forged.new)
    deliverer.define_singleton_method(:send_via) { |*, **| raise Minitest::Assertion, "delivered to the forged MX" }
    message = MailOnRails::SmtpOutboundMessage.create!(mail_from: "a@hosted.test", recipient: "x@dest.test",
                                                       data: "From: a@hosted.test\r\n\r\nhi", next_attempt_at: Time.current)

    error = assert_raises(Deliverer::TransientError) { deliverer.deliver(message) }
    assert_match(/dest\.test: its MTA-STS enforce policy has expired and the _mta-sts lookup failed/, error.message)
  end

  test "a failed lookup still keeps an unexpired policy, and changes nothing where none demanded TLS" do
    cache!(age: 2.hours)
    assert_predicate Policy.lookup("dest.test", dns: TIMEOUT).policy, :enforce?

    cache!(domain: "testing.test", mode: "testing", age: 25.hours)
    assert_nil Policy.lookup("testing.test", dns: TIMEOUT).policy

    assert_nil Policy.lookup("never-seen.test", dns: TIMEOUT).policy
  end

  test "an answered lookup with no record still ends an expired policy" do
    # RFC 8461: past max_age, a domain that publishes nothing has no
    # policy. What keeps this from being the attack is the refresh below.
    cache!(age: 25.hours)

    assert_nil Policy.lookup("dest.test", dns: STRIPPED).policy
  end

  # --- the refresh ---------------------------------------------------------

  test "revalidate! takes what the policy host serves now and restarts max_age" do
    policy = cache!(age: 23.hours)
    served = "version: STSv1\nmode: enforce\nmx: mx.dest.test\nmx: mx2.dest.test\nmax_age: 604800\n"

    with_policy_hosts("dest.test" => served) { policy.revalidate! }

    policy.reload
    assert_operator policy.fetched_at, :>, 1.minute.ago
    assert_equal 604_800, policy.max_age
    assert_equal %w[mx.dest.test mx2.dest.test], policy.mx_patterns
    assert_equal "id1", policy.sts_id, "the TXT id is the delivery path's to update"
  end

  test "revalidate! leaves the row alone when the host serves no valid policy" do
    policy = cache!(age: 23.hours)
    before = policy.fetched_at

    with_policy_hosts("dest.test" => "version: STSv1\nmode: sideways\n") do
      assert_raises(Policy::FetchError) { policy.revalidate! }
    end

    assert_in_delta before.to_f, policy.reload.fetched_at.to_f, 0.001
    assert_predicate policy, :enforce?
  end

  test "the job re-fetches every cached policy, so one still published never reaches its expiry" do
    cache!(domain: "dest.test", age: 23.hours)
    cache!(domain: "other.test", age: 5.hours)

    with_policy_hosts("dest.test" => POLICY_BODY, "other.test" => POLICY_BODY) do |fetched|
      MailOnRails::RefreshMtaStsPoliciesJob.new.perform
      assert_equal %w[dest.test other.test], fetched, "least recently fetched first"
    end

    Policy.find_each do |policy|
      assert_operator policy.fetched_at, :>, 1.minute.ago, policy.domain
      assert_not policy.expired?(now: 23.hours.from_now), "#{policy.domain}: good for another max_age"
    end
    # The stripped-TXT forgery that worked at 25 hours now meets a policy.
    assert_predicate Policy.lookup("dest.test", dns: STRIPPED).policy, :enforce?
  end

  test "one host failing does not stop the others, and its row keeps its own clock" do
    failing = cache!(domain: "down.test", age: 23.hours)
    cache!(domain: "dest.test", age: 5.hours)
    before = failing.fetched_at

    with_policy_hosts("down.test" => Policy::FetchError.new("Timeout::Error: execution expired"),
                      "dest.test" => POLICY_BODY) do
      MailOnRails::RefreshMtaStsPoliciesJob.new.perform
    end

    assert_in_delta before.to_f, failing.reload.fetched_at.to_f, 0.001
    assert_operator Policy.find_by!(domain: "dest.test").fetched_at, :>, 1.minute.ago
  end

  test "a policy long expired and still unfetchable is forgotten; one merely expired is kept" do
    forget = MailOnRails::RefreshMtaStsPoliciesJob::FORGET_AFTER
    cache!(domain: "gone.test", age: forget + 2.days)
    cache!(domain: "lapsed.test", age: 3.days)

    with_policy_hosts({}) { MailOnRails::RefreshMtaStsPoliciesJob.new.perform }

    assert_equal [ "lapsed.test" ], Policy.pluck(:domain)
  end

  test "a run stops starting fetches once its time budget is spent" do
    cache!
    job = MailOnRails::RefreshMtaStsPoliciesJob
    original = job::RUN_BUDGET
    job.send(:remove_const, :RUN_BUDGET)
    job.const_set(:RUN_BUDGET, 0.seconds)

    with_policy_hosts("dest.test" => POLICY_BODY) do |fetched|
      job.new.perform
      assert_empty fetched
    end
  ensure
    job.send(:remove_const, :RUN_BUDGET)
    job.const_set(:RUN_BUDGET, original)
  end

  test "nothing is fetched while MTA-STS is switched off" do
    cache!
    MailOnRails::Settings.overrides = { mta_sts: false }

    with_policy_hosts("dest.test" => POLICY_BODY) do |fetched|
      MailOnRails::RefreshMtaStsPoliciesJob.new.perform
      assert_empty fetched
    end
  end
end
