# frozen_string_literal: true

require_relative "test_helper"
require "fake_resolver"
require "socket"
require "openssl"

# Everything a recipient domain can make one outbound delivery cost is
# bounded (audit 2026-12-22 H1). The MX it names, the replies that MX
# sends and the policy host beside it are all a stranger's - anyone whose
# domain publishes a DMARC rua gets a report queued to it - and before
# this each of them could hold a job thread, or grow the process, for as
# long as it liked:
#
#   - one attempt's SMTP sessions share a wall-clock budget;
#   - a reply line, and the number of lines in a reply, are capped;
#   - the error text kept in the row and quoted in the bounce is cut;
#   - an attempt looks at 8 MX names and 2 addresses each;
#   - the MTA-STS (and BIMI) fetch has a deadline and a header ceiling;
#   - a row whose run never came back is charged the attempt.
#
# The servers here are loopback sockets playing the hostile side.
class H1OutboundBoundsTest < DbSuite::TestCase
  Deliverer = MailOnRails::OutboundDeliverer
  Message = MailOnRails::SmtpOutboundMessage
  Answer = MailOnRails::SenderAuth::Dns::Answer

  class Resolver < FakeResolver
    def mx_answer(_name) = Answer.new(records: [ [ 10, "mx.evil.test" ] ], secure: false)
    def tlsa(_name) = Answer.new(records: [], secure: false)
  end

  def setup
    super
    @servers = []
    @threads = []
    ActiveJob::Base.logger = ActiveSupport::Logger.new(File::NULL)
  end

  def teardown
    @servers.each { |server| server.close rescue nil }
    @threads.each(&:kill)
    MailOnRails::Settings.reset!
  end

  # A loopback listener; each connection is handed to +handler+ on its
  # own thread. Returns the port.
  def serve(&handler)
    server = TCPServer.new("127.0.0.1", 0)
    @servers << server
    @threads << Thread.new do
      loop do
        client = server.accept
        @threads << Thread.new(client) do |socket|
          handler.call(socket)
        rescue StandardError
          nil
        ensure
          socket.close rescue nil
        end
      end
    rescue IOError, SystemCallError
      nil
    end
    server.addr[1]
  end

  # The one shim: the hostile MX is a public address on port 25 in life,
  # loopback on a high port here (vet_targets would refuse loopback).
  def deliverer_for(port, budget: nil)
    deliverer = Deliverer.new(dns: Resolver.new({}))
    deliverer.define_singleton_method(:vet_targets) { |_hosts| [ [ [ "mx.evil.test", port, "127.0.0.1" ] ], [] ] }
    deliverer.define_singleton_method(:session_budget) { |_message| budget } if budget
    deliverer
  end

  # What SendDmarcReportsJob queues toward a rua address: TLS-Required: No
  # puts it on the plain opportunistic path, no MTA-STS lookup.
  def queue_report(recipient: "rua@evil.test", **attributes)
    Message.create!(mail_from: "dmarc@hosted.test", recipient: recipient, next_attempt_at: Time.current,
                    data: "From: dmarc@hosted.test\r\nTo: #{recipient}\r\nSubject: Report Domain: evil.test\r\n" \
                          "TLS-Required: No\r\n\r\nreport\r\n", **attributes)
  end

  def with_constant(owner, name, value)
    original = owner.const_get(name)
    owner.send(:remove_const, name)
    owner.const_set(name, value)
    yield
  ensure
    owner.send(:remove_const, name)
    owner.const_set(name, original)
  end

  def with_delivery_stub(stub)
    singleton = Deliverer.singleton_class
    original = Deliverer.method(:deliver)
    singleton.define_method(:deliver) { |message| stub.call(message) }
    yield
  ensure
    singleton.define_method(:deliver, original)
  end

  def elapsed
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  # A polite MX up to the point the block takes over: +on+ maps a command
  # word to what is written back.
  def polite_session(socket, replies = {})
    socket.write("220 mx.evil.test ESMTP\r\n")
    while (line = socket.gets)
      word = line[/\A[A-Za-z]+/].to_s.upcase
      reply = replies.fetch(word) do
        { "EHLO" => "250 mx.evil.test\r\n", "MAIL" => "250 ok\r\n", "RCPT" => "250 ok\r\n",
          "DATA" => "354 go\r\n", "QUIT" => "221 bye\r\n" }[word]
      end
      if word == "DATA" && reply.to_s.start_with?("354")
        socket.write(reply)
        nil until socket.gets == ".\r\n"
        reply = replies.fetch(:accepted, "250 queued\r\n")
      end
      next if reply == :silence

      socket.write(reply) if reply
      break if word == "QUIT"
    end
  end

  # --- the session deadline -------------------------------------------

  test "a server that keeps the greeting going is abandoned when the attempt's budget runs out" do
    # One continuation line every 100 ms: no read ever waits long enough
    # to trip READ_TIMEOUT, which is all that bounded the session before.
    port = serve { |socket| loop { socket.write("220-please hold\r\n"); sleep 0.1 } }
    message = queue_report

    error = nil
    took = elapsed do
      error = assert_raises(Deliverer::TransientError) { deliverer_for(port, budget: 1).deliver(message) }
    end

    assert_match(/mx\.evil\.test: SMTP session abandoned, the attempt ran past its time budget/, error.message)
    assert_operator took, :<, 4, "the budget, not the server, decides when the session ends"
  end

  test "the job charges the abandoned attempt to the message and frees its thread" do
    port = serve { |socket| loop { socket.write("220-please hold\r\n"); sleep 0.1 } }
    message = queue_report
    deliverer = deliverer_for(port, budget: 1)

    took = elapsed do
      with_delivery_stub(->(row) { deliverer.deliver(row) }) { MailOnRails::DeliverSmtpOutboundJob.new.perform }
    end

    message.reload
    assert_operator took, :<, 4
    assert_predicate message, :pending?
    assert_equal 1, message.attempts
    assert_match(/time budget/, message.last_error)
    assert_operator message.next_attempt_at, :>, Time.current
  end

  test "a spent budget ends the attempt instead of giving the next target a fresh one" do
    deliverer = Deliverer.new(dns: Resolver.new({}))
    deliverer.define_singleton_method(:vet_targets) do |_hosts|
      [ [ [ "mx1.evil.test", 1, "127.0.0.1" ], [ "mx2.evil.test", 1, "127.0.0.1" ] ], [] ]
    end
    deliverer.define_singleton_method(:session_budget) { |_message| 0 }
    built = []
    real = deliverer.method(:build_smtp)
    deliverer.define_singleton_method(:build_smtp) { |host, *rest, **opts| built << host; real.call(host, *rest, **opts) }

    error = assert_raises(Deliverer::TransientError) { deliverer.deliver(queue_report) }

    assert_match(/mx1\.evil\.test: not tried, the attempt's time budget was already spent/, error.message)
    assert_equal [ "mx1.evil.test" ], built, "the second target was never approached"
  end

  test "the budget grows with the message and stays under the stuck threshold" do
    deliverer = Deliverer.new(dns: Resolver.new({}))
    budget = ->(bytes) { deliverer.send(:session_budget, Struct.new(:data).new("x" * bytes)) }

    assert_equal Deliverer::SESSION_DEADLINE, budget.call(100)
    assert_equal Deliverer::SESSION_DEADLINE + 16, budget.call(16 * Deliverer::DEADLINE_BYTES_PER_SECOND)
    assert_equal Deliverer::MAX_SESSION_DEADLINE, budget.call(64 * 1024 * 1024)
    assert_operator Deliverer::MAX_SESSION_DEADLINE, :<, Message::STUCK_AFTER.to_i,
                    "a row is only reclaimed once no live attempt can still be working on it"
  end

  test "a goodbye that never comes does not undo an accepted message" do
    port = serve { |socket| polite_session(socket, "QUIT" => :silence) }
    outcome = nil

    took = elapsed do
      with_constant(Deliverer, :FINISH_TIMEOUT, 0.5) { outcome = deliverer_for(port).deliver(queue_report) }
    end

    assert_equal :delivered, outcome
    assert_operator took, :<, 4, "QUIT has its own short budget"
  end

  test "a goodbye that never comes does not replace the refusal that came before it" do
    port = serve { |socket| polite_session(socket, "RCPT" => "550 5.1.1 no such user\r\n", "QUIT" => :silence) }

    error = with_constant(Deliverer, :FINISH_TIMEOUT, 0.5) do
      assert_raises(Deliverer::PermanentError) { deliverer_for(port).deliver(queue_report) }
    end
    assert_match(/550 5\.1\.1 no such user/, error.message)
  end

  # --- the reply reader ------------------------------------------------

  test "a reply line with no end is refused instead of buffered" do
    sent = 0
    port = serve do |socket|
      socket.write("220-")
      chunk = "A" * 65_536
      loop { sent += socket.write(chunk) }
    end

    error = nil
    took = elapsed { error = assert_raises(Deliverer::TransientError) { deliverer_for(port).deliver(queue_report) } }

    assert_match(/reply line of more than #{Deliverer::MAX_REPLY_LINE_BYTES} bytes refused/, error.message)
    assert_operator took, :<, 4
  end

  test "a 1 MiB reply line is refused wherever in the session it comes" do
    port = serve { |socket| polite_session(socket, "MAIL" => "250 #{"B" * 1_048_576}\r\n") }

    error = assert_raises(Deliverer::TransientError) { deliverer_for(port).deliver(queue_report) }
    assert_match(/reply line of more than 2048 bytes refused/, error.message)
  end

  test "a reply of endless continuation lines is refused" do
    port = serve { |socket| loop { socket.write("220-still here\r\n") } }

    error = nil
    took = elapsed { error = assert_raises(Deliverer::TransientError) { deliverer_for(port).deliver(queue_report) } }

    assert_match(/reply of more than #{Deliverer::MAX_REPLY_LINES} continuation lines refused/, error.message)
    assert_operator took, :<, 4
  end

  test "an ordinary multi-line reply still reads, to the last line" do
    capabilities = (1..40).map { |i| "250-X-CAP#{i}\r\n" }.join + "250 SIZE 1000000\r\n"
    port = serve { |socket| polite_session(socket, "EHLO" => capabilities) }

    assert_equal :delivered, deliverer_for(port).deliver(queue_report)
  end

  test "every client build_smtp makes reads its replies bounded" do
    deliverer = Deliverer.new(dns: Resolver.new({}))
    modes = %i[requiretls relaxed sts_enforce smarthost_starttls smarthost_smtps opportunistic].map do |mode|
      Deliverer::HostPolicy.new(mode: mode)
    end
    modes << Deliverer::HostPolicy.new(mode: :dane, tlsa_records: [])

    modes.each do |policy|
      smtp = deliverer.send(:build_smtp, "mx.example.test", 25, policy, address: "192.0.2.1")
      assert_kind_of Deliverer::BoundedReplies, smtp, policy.mode.to_s
    end
  end

  # --- stored error text -----------------------------------------------

  test "a refusal spread over many long lines is cut before it is stored or bounced" do
    account = MailOnRails::EmailAccount.create!(email: "dmarc@hosted.test", password: "a-long-test-password")
    # 60 lines of 2,000 bytes: inside both reply limits, 120 KB in all,
    # with control characters for good measure.
    refusal = (1..60).map { "550-\e[31m\x07#{"B" * 1_990}\r\n" }.join + "550 5.1.1 no\r\n"
    port = serve { |socket| polite_session(socket, "RCPT" => refusal) }
    message = queue_report
    deliverer = deliverer_for(port)

    with_delivery_stub(->(row) { deliverer.deliver(row) }) { MailOnRails::DeliverSmtpOutboundJob.new.perform }

    message.reload
    assert_predicate message, :failed?
    assert_operator message.last_error.bytesize, :<=, Message::MAX_ERROR_BYTES
    assert_match(/\Amx\.evil\.test: 550-/, message.last_error)
    refute_match(/[[:cntrl:]]/, message.last_error)

    dsn = account.mailboxes.find_by!(name: "INBOX").email_messages.sole
    assert_operator dsn.raw.bytesize, :<, 4_096, "the bounce quotes the cut text, twice, and little else"
  end

  test "clean_error keeps one bounded line of valid text" do
    assert_equal "mx: 550 no", Message.clean_error("mx: 550\r\n no\n")
    assert_equal "a b c", Message.clean_error("a\0b\e\u202Ec")
    assert_equal "caf?", Message.clean_error("caf\xE9".b)
    assert_equal "", Message.clean_error(nil)

    long = Message.clean_error("é" * 1_000)
    assert_operator long.bytesize, :<=, Message::MAX_ERROR_BYTES
    assert long.valid_encoding?, "cut on a character boundary"
    assert long.end_with?("...")
  end

  test "record_failure! and the DSN cut the error whoever the caller is" do
    message = queue_report
    message.record_failure!("x" * 5_000, permanent: false)
    assert_equal Message::MAX_ERROR_BYTES, message.reload.last_error.bytesize

    notice = MailOnRails::DeliveryStatusNotification.failure(message: message, error: "y\x07" * 5_000)
    assert_operator notice.to_s.bytesize, :<, 4_096
  end

  # --- MX fan-out ------------------------------------------------------

  class Fan
    attr_reader :calls

    def initialize(names)
      @names = names
      @calls = Hash.new(0)
    end

    def txt(_name) = []
    def mx_answer(_name) = Answer.new(records: (1..@names).map { |i| [ 10, "mx#{i}.evil.test" ] }, secure: false)
    def tlsa(_name) = Answer.new(records: [], secure: false)
    def aaaa(_name) = []

    def a(_name)
      @calls[:a] += 1
      %w[198.41.0.4 198.41.0.5 198.41.0.6 198.41.0.7 198.41.0.8]
    end
  end

  test "an attempt looks at 8 MX names and 2 addresses each, however many are published" do
    dns = Fan.new(50)
    deliverer = Deliverer.new(dns: dns)
    tried = []
    deliverer.define_singleton_method(:send_via) do |host, _port, _message, address:, **|
      tried << [ host, address ]
      raise Net::OpenTimeout, "execution expired"
    end

    assert_raises(Deliverer::TransientError) { deliverer.deliver(queue_report) }

    assert_equal Deliverer::MAX_MX_HOSTS, dns.calls[:a], "names past the cap are not even resolved"
    assert_equal Deliverer::MAX_MX_HOSTS * Deliverer::MAX_ADDRESSES_PER_HOST, tried.size
    assert_equal 8, tried.map(&:first).uniq.size
    assert_equal 16, tried.size
  end

  # --- the stuck sweep -------------------------------------------------

  def stuck!(message, attempts: 0)
    Message.where(id: message.id).update_all(status: Message.statuses[:delivering], attempts: attempts,
                                             updated_at: (Message::STUCK_AFTER + 1.minute).ago)
  end

  test "a row whose run never came back is charged the attempt and backs off" do
    message = queue_report
    stuck!(message)
    started = []

    with_delivery_stub(->(row) { started << row.id }) { MailOnRails::DeliverSmtpOutboundJob.new.perform }

    message.reload
    assert_empty started, "not handed straight to this run: it waits out its backoff like any failure"
    assert_predicate message, :pending?
    assert_equal 1, message.attempts
    assert_match(/did not finish within 15 minutes/, message.last_error)
    assert_operator message.next_attempt_at, :>, Time.current
  end

  test "a destination that hangs every attempt runs out of attempts and bounces" do
    account = MailOnRails::EmailAccount.create!(email: "carol@example.test", password: "a-long-test-password")
    message = Message.create!(mail_from: account.email, recipient: "x@evil.test", next_attempt_at: Time.current,
                              data: "From: carol@example.test\r\n\r\nhi")
    sweeps = 0

    # Each run claims the row and never returns (the thread is killed
    # mid-delivery); the clock then moves past the stuck threshold.
    until message.reload.failed?
      sweeps += 1
      flunk "attempts never ran out" if sweeps > Message::MAX_ATTEMPTS + 2
      Message.where(id: message.id, status: Message.statuses[:pending]).update_all(next_attempt_at: 1.minute.ago)
      with_delivery_stub(->(_row) { Thread.current.kill }) do
        Thread.new { ActiveRecord::Base.connection_pool.with_connection { MailOnRails::DeliverSmtpOutboundJob.new.perform } }.join
      end
      assert_predicate message.reload, :delivering?, "left claimed by the run that never came back"
      stuck!(message, attempts: message.attempts)
      with_delivery_stub(->(_row) { flunk "nothing is due in the sweeping run" }) do
        MailOnRails::DeliverSmtpOutboundJob.new.perform
      end
    end

    assert_equal Message::MAX_ATTEMPTS, message.attempts
    dsn = account.mailboxes.find_by!(name: "INBOX").email_messages.sole
    assert_match(/did not finish within 15 minutes/, dsn.raw)
  end

  test "a row a live run claimed a moment ago is left alone" do
    message = queue_report
    Message.where(id: message.id).update_all(status: Message.statuses[:delivering], updated_at: 2.minutes.ago)

    with_delivery_stub(->(_row) { flunk "claimed elsewhere" }) { MailOnRails::DeliverSmtpOutboundJob.new.perform }

    message.reload
    assert_predicate message, :delivering?
    assert_equal 0, message.attempts
  end

  # --- the policy and logo fetches ---------------------------------------

  # A throwaway CA and a certificate for +host+ signed by it, for the
  # loopback HTTPS servers below.
  def tls_material(host)
    ca_key = OpenSSL::PKey::EC.generate("prime256v1")
    ca = certificate("/CN=H1 test CA", ca_key, issuer: nil, issuer_key: ca_key, ca: true)
    key = OpenSSL::PKey::EC.generate("prime256v1")
    leaf = certificate("/CN=#{host}", key, issuer: ca, issuer_key: ca_key, san: "DNS:#{host}")
    context = OpenSSL::SSL::SSLContext.new
    context.cert = leaf
    context.key = key
    store = OpenSSL::X509::Store.new
    store.add_cert(ca)
    [ context, store ]
  end

  def certificate(subject, key, issuer:, issuer_key:, ca: false, san: nil)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = rand(1..1_000_000)
    cert.subject = OpenSSL::X509::Name.parse(subject)
    cert.issuer = issuer ? issuer.subject : cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = issuer || cert
    cert.add_extension(factory.create_extension("basicConstraints", "CA:TRUE", true)) if ca
    cert.add_extension(factory.create_extension("subjectAltName", san)) if san
    cert.sign(issuer_key, "SHA256")
    cert
  end

  # An HTTPS listener for +host+ that reads the request and hands the TLS
  # socket to the block. Returns [port, trust store].
  def serve_https(host, &handler)
    context, store = tls_material(host)
    port = serve do |socket|
      tls = OpenSSL::SSL::SSLSocket.new(socket, context)
      tls.sync_close = true
      tls.accept
      nil while (line = tls.gets) && line != "\r\n"
      handler.call(tls)
    end
    [ port, store ]
  end

  # Net::HTTP.new, for the block, connects to the loopback port and
  # trusts the test CA; everything else about the client is the code
  # under test's own doing.
  def with_http_to(port, store)
    original = Net::HTTP.method(:new)
    Net::HTTP.singleton_class.define_method(:new) do |host, _port = nil, *_rest|
      original.call(host, port).tap { |http| http.cert_store = store }
    end
    yield
  ensure
    Net::HTTP.singleton_class.define_method(:new, original)
  end

  test "a policy host that drips header lines fails the fetch at the deadline" do
    port, store = serve_https("mta-sts.evil.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
      loop { tls.write("X-Hold: please\r\n"); sleep 0.1 }
    end

    error = nil
    took = elapsed do
      with_constant(MailOnRails::MtaStsPolicy, :DEADLINE, 1) do
        with_http_to(port, store) do
          error = assert_raises(MailOnRails::MtaStsPolicy::FetchError) do
            MailOnRails::MtaStsPolicy.fetch_policy_body_from("mta-sts.evil.test", "127.0.0.1")
          end
        end
      end
    end

    assert_match(/Timeout::Error/, error.message)
    assert_operator took, :<, 4
  end

  test "a policy host that drips the body fails the fetch at the deadline" do
    port, store = serve_https("mta-sts.evil.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
      loop { tls.write("#"); sleep 0.1 }
    end

    took = elapsed do
      with_constant(MailOnRails::MtaStsPolicy, :DEADLINE, 1) do
        with_http_to(port, store) do
          assert_raises(MailOnRails::MtaStsPolicy::FetchError) do
            MailOnRails::MtaStsPolicy.fetch_policy_body_from("mta-sts.evil.test", "127.0.0.1")
          end
        end
      end
    end
    assert_operator took, :<, 4
  end

  test "a policy host's endless header line is cut off at the header ceiling" do
    sent = 0
    port, store = serve_https("mta-sts.evil.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\nX-Filler: ")
      chunk = "A" * 16_384
      loop { sent += tls.write(chunk) }
    end

    error = with_http_to(port, store) do
      assert_raises(MailOnRails::MtaStsPolicy::FetchError) do
        MailOnRails::MtaStsPolicy.fetch_policy_body_from("mta-sts.evil.test", "127.0.0.1")
      end
    end

    ceiling = MailOnRails::MtaStsPolicy::MAX_POLICY_BYTES + MailOnRails::HttpReadCap::HEADER_BYTES
    assert_match(/response larger than #{ceiling} bytes/, error.message)
  end

  test "endless header lines are cut off the same way" do
    port, store = serve_https("mta-sts.evil.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\n")
      loop { tls.write("X-Filler: #{"A" * 1_000}\r\n") }
    end

    error = with_http_to(port, store) do
      assert_raises(MailOnRails::MtaStsPolicy::FetchError) do
        MailOnRails::MtaStsPolicy.fetch_policy_body_from("mta-sts.evil.test", "127.0.0.1")
      end
    end
    assert_match(/response larger than/, error.message)
  end

  test "an honest policy is still fetched" do
    policy = "version: STSv1\r\nmode: enforce\r\nmx: mx.dest.test\r\nmax_age: 86400\r\n"
    port, store = serve_https("mta-sts.dest.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: #{policy.bytesize}\r\n" \
                "Connection: close\r\n\r\n#{policy}")
    end

    body = with_http_to(port, store) { MailOnRails::MtaStsPolicy.fetch_policy_body_from("mta-sts.dest.test", "127.0.0.1") }
    assert_equal policy, body
  end

  test "only the first few addresses of a policy host are tried" do
    singleton = MailOnRails::MtaStsPolicy.singleton_class
    originals = %i[routable_policy_ips fetch_policy_body_from].to_h { |name| [ name, MailOnRails::MtaStsPolicy.method(name) ] }
    tried = []
    singleton.define_method(:routable_policy_ips) { |_host| (1..40).map { |i| "198.41.0.#{i}" } }
    singleton.define_method(:fetch_policy_body_from) do |_host, address|
      tried << address
      raise MailOnRails::MtaStsPolicy::UnreachableError, "#{address}: Net::OpenTimeout"
    end

    assert_raises(MailOnRails::MtaStsPolicy::UnreachableError) { MailOnRails::MtaStsPolicy.fetch_policy_body("evil.test") }
    assert_equal MailOnRails::MtaStsPolicy::MAX_POLICY_ADDRESSES, tried.size
  ensure
    originals.each { |name, original| singleton.define_method(name, original) }
  end

  test "the logo fetch has the same header ceiling" do
    port, store = serve_https("logo.evil.test") do |tls|
      tls.write("HTTP/1.1 200 OK\r\nX-Filler: ")
      chunk = "A" * 16_384
      loop { tls.write(chunk) }
    end
    fetcher = MailOnRails::BimiFetcher.new
    fetcher.define_singleton_method(:vetted_addresses) { |_uri| [ "127.0.0.1" ] }

    error = with_http_to(port, store) do
      assert_raises(MailOnRails::BimiFetcher::Error) { fetcher.fetch("https://logo.evil.test/logo.svg") }
    end
    assert_match(/response larger than/, error.message)
  end
end
