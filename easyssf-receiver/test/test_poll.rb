# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "uri"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# +SsfPollerTests+ and +SsfPollerRateLimitTests+ of the Java library, +receiver/poll_test.go+ of
# the Go port, +tests/test_poll.py+ of the Python port.
#
# Where a Python test wraps the transport of the client (the rate limiting transport), the test
# here answers at the interceptor of the client.
class PollTest < Minitest::Test
  include EasySsf
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  ManualClock = EasySsf::Testing::ManualClock
  ACCESS_TOKEN = EasySsf::Testing::ACCESS_TOKEN
  AUDIENCE = EasySsf::Testing::AUDIENCE
  CLIENT_ID = EasySsf::Testing::CLIENT_ID
  CLIENT_SECRET = EasySsf::Testing::CLIENT_SECRET

  # Counts the SETs it handled.
  class Recorder
    def initialize
      @lock = Mutex.new
      @count = 0
    end

    def handle(_context)
      @lock.synchronize { @count += 1 }
    end

    def count
      @lock.synchronize { @count }
    end
  end

  # A poll endpoint that becomes known later, as the one of a stream being registered.
  class KnownEndpoint
    def initialize
      @lock = Mutex.new
      @url = nil
    end

    def url=(url)
      @lock.synchronize { @url = url }
    end

    def call
      @lock.synchronize { @url }
    end
  end

  class Gauge < NoopMetrics
    def initialize
      super
      @lock = Mutex.new
      @values = []
      @polls = []
    end

    def pending_acks_changed(_transmitter, pending_acks)
      @lock.synchronize { @values << pending_acks }
    end

    def poll_completed(_transmitter, _duration, success)
      @lock.synchronize { @polls << success }
    end

    def values
      @lock.synchronize { @values.dup }
    end

    def polls
      @lock.synchronize { @polls.dup }
    end
  end

  # Where the pollers and processors of the tests log what they reject and what fails.
  def quiet
    @quiet ||= Logger.new(File::NULL)
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  def verifier(transmitter)
    keys = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    JwtVerifier.new(transmitter.issuer, keys, EasySsf.default_verifier_options.with(expected_audiences: [AUDIENCE]))
  end

  def processor(transmitter, *handlers)
    Processor.new(verifier(transmitter), dedup_store: InMemoryJtiDedupStore.new(10),
                                         options: ProcessorOptions.new(logger: quiet)).add_handler(*handlers)
  end

  def token_provider(transmitter)
    ClientCredentialsTokenProvider.new(transmitter.client, transmitter.token_url, CLIENT_ID, CLIENT_SECRET)
  end

  # The defaults of the tests, +default_poller_options()+ in the Python tests: they log nowhere.
  def default_options(**)
    EasySsf.default_poller_options.with(logger: quiet, **)
  end

  def poller_options(**)
    default_options(interval: 0.1, endpoint_retry: 0.02, **)
  end

  def poller_with(transmitter, processor, options)
    Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
               processor, options: options)
  end

  def poller(transmitter, recorder = nil)
    poller_with(transmitter, processor(transmitter, *[recorder].compact), poller_options)
  end

  def queue(transmitter)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set(encoded_set)
    EasySsf::Testing.claims_of(encoded_set)["jti"]
  end

  # How many threads of pollers are alive.
  def poller_threads
    Thread.list.count { |thread| thread.name == "easyssf-poller" && thread.alive? }
  end

  def monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def test_start_is_idempotent_and_stop_ends_the_polling_task
    transmitter = TestTransmitter.new
    p = poller(transmitter, Recorder.new)

    refute_predicate p, :running?
    p.start
    p.start

    assert_predicate p, :running?
    eventually(what: "a poll") { transmitter.poll_requests.positive? }
    p.stop

    refute_predicate p, :running?
    polls = transmitter.poll_requests
    during(duration: 0.25, what: "no more polls") { transmitter.poll_requests == polls }
    p.stop
  end

  # not in the Python suite: start starts one thread however many threads call it
  def test_concurrent_starts_start_one_polling_thread
    transmitter = TestTransmitter.new
    p = poller_with(transmitter, processor(transmitter), default_options(interval: 60))
    before = poller_threads
    Array.new(8) { Thread.new { p.start } }.each(&:join)

    assert_equal before + 1, poller_threads
    eventually(what: "the first poll") { transmitter.poll_requests == 1 }
    Array.new(4) { Thread.new { p.stop } }.each(&:join)

    refute_predicate p, :running?
    assert_equal before, poller_threads
    assert_equal 1, transmitter.poll_requests
  end

  def test_handles_and_acknowledges_available_sets
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = poller(transmitter, recorder)
    jti = queue(transmitter)

    assert_equal 1, p.poll_now
    assert_equal 1, recorder.count
    assert_equal [jti], transmitter.acknowledged_sets, "acknowledged with a second, immediate request"
    assert_equal 0, transmitter.queued_set_count
    assert_equal 0, p.pending_ack_count
    refute_nil p.last_successful_poll_at
    assert_nil p.last_poll_error
    assert_equal 0, p.poll_now, "nothing more"
  end

  def test_fetches_all_sets_when_more_are_available_than_fit_in_one_request
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = poller_with(transmitter, processor(transmitter, recorder), poller_options(max_events: 2))
    5.times { queue(transmitter) }

    assert_equal 5, p.poll_now
    assert_equal 5, recorder.count
    assert_equal 5, transmitter.acknowledged_sets.size
  end

  # Fails on the SET whose +jti+ it is given, and says which SETs it was called for.
  class FailingOn
    attr_accessor :jti

    def initialize
      @lock = Mutex.new
      @handled = []
      @jti = nil
    end

    def call(context)
      @lock.synchronize { @handled << context.event_token.jti }
      raise "the handler is down" if context.event_token.jti == @jti
    end

    def handled
      @lock.synchronize { @handled.dup }
    end
  end

  def test_does_not_fetch_the_backlog_while_no_set_could_be_settled
    # RFC 8936, section 2.4: a SET that was neither acknowledged nor reported comes back with the
    # next request, so asking for more would only call the handler that failed on it again
    transmitter = TestTransmitter.new
    handler = FailingOn.new
    p = poller_with(transmitter, processor(transmitter, handler), poller_options(max_events: 1))
    first = queue(transmitter)
    second = queue(transmitter)
    handler.jti = first

    assert_equal 1, p.poll_now
    assert_equal 1, transmitter.poll_requests, "more was asked for although nothing was settled"
    assert_equal [first], handler.handled, "the failing handler was called again within the poll"
    assert_empty transmitter.acknowledged_sets
    # the next poll tries again, and the backlog is fetched once the handler recovered
    handler.jti = nil

    assert_equal 2, p.poll_now
    assert_equal [first, second], transmitter.acknowledged_sets
  end

  def test_fetches_the_backlog_past_a_set_that_could_not_be_handled
    transmitter = TestTransmitter.new
    handler = FailingOn.new
    p = poller_with(transmitter, Processor.new(verifier(transmitter), dedup_store: InMemoryJtiDedupStore.new(100),
                                                                      options: ProcessorOptions.new(logger: quiet))
                                          .add_handler(handler), poller_options(max_events: 2))
    first = queue(transmitter)
    others = Array.new(10) { queue(transmitter) }
    handler.jti = first

    assert_equal 11, p.poll_now, "a SET that came back within the poll is counted once"
    assert_equal others.sort, transmitter.acknowledged_sets.sort, "the SETs behind the failing one were not fetched"
    assert_equal 1, handler.handled.count(first), "the failing handler was called again within the poll"
    assert_equal [first, *others].sort, handler.handled.sort
    # the next poll tries the one left again
    p.poll_now

    assert_equal 2, handler.handled.count(first)
  end

  def test_reports_invalid_set_to_the_transmitter
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = poller(transmitter, recorder)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"
    claims["jti"] = "bad"
    transmitter.queue_set_with_jti("bad", transmitter.sign_set(claims))
    transmitter.queue_set_with_jti("garbage", "not a set")

    assert_equal 2, p.poll_now
    assert_equal 0, recorder.count, "fetched, not handled"
    codes = transmitter.reported_errors.to_h { |reported| [reported.jti, reported.code] }

    assert_equal({ "bad" => ErrorCode::INVALID_AUDIENCE, "garbage" => ErrorCode::INVALID_REQUEST }, codes)
    assert_empty transmitter.acknowledged_sets
  end

  def test_reports_set_whose_jti_differs_from_the_key_it_is_listed_under_without_handling_it
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = poller(transmitter, recorder)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    jti = EasySsf::Testing.claims_of(encoded_set)["jti"]
    transmitter.queue_set_with_jti("another-key", encoded_set)
    valid = queue(transmitter)

    assert_equal 2, p.poll_now
    # the SET is not handled, and the error names the key so that the transmitter drops it
    assert_equal 1, recorder.count
    assert_equal [valid], transmitter.acknowledged_sets
    reported = transmitter.reported_errors.map { |error| [error.jti, error.code] }

    assert_equal [["another-key", ErrorCode::INVALID_REQUEST]], reported
    assert_includes transmitter.reported_errors[0].description, jti
    assert_includes transmitter.reported_errors[0].description, "another-key"
  end

  def test_does_not_acknowledge_set_that_could_not_be_handled_so_that_it_is_delivered_again
    transmitter = TestTransmitter.new
    attempts = 0
    failing = lambda do |_context|
      attempts += 1
      raise "first attempt fails" if attempts == 1
    end
    p = poller_with(transmitter, processor(transmitter).add_handler(failing), poller_options)
    jti = queue(transmitter)

    assert_equal 1, p.poll_now
    assert_empty transmitter.acknowledged_sets
    assert_equal 1, transmitter.queued_set_count, "not acknowledged"
    # delivered again with the next poll
    assert_equal 1, p.poll_now
    assert_equal [jti], transmitter.acknowledged_sets
    assert_equal 2, attempts, "redelivered"
  end

  def test_poller_obtains_new_access_token_when_the_transmitter_rejects_the_current_one
    transmitter = TestTransmitter.new
    p = Poller.new(transmitter.client, token_provider(transmitter), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter, Recorder.new), options: poller_options)
    p.poll_now
    transmitter.expire_access_tokens
    queue(transmitter)

    assert_equal 1, p.poll_now
    assert_equal 2, transmitter.token_requests, "new token"
  end

  def test_does_not_poll_while_the_poll_endpoint_is_unknown
    transmitter = TestTransmitter.new
    known = KnownEndpoint.new
    p = Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN), known, processor(transmitter),
                   options: poller_options)

    assert_equal 0, p.poll_now
    assert_equal 0, transmitter.poll_requests
    assert_nil p.last_poll_at
    assert_equal 0, p.pending_ack_count, "not polled"
    known.url = transmitter.poll_url
    p.poll_now

    assert_equal 1, transmitter.poll_requests, "polled"
  end

  def test_polls_soon_after_the_endpoint_becomes_known_instead_of_waiting_the_interval
    transmitter = TestTransmitter.new
    known = KnownEndpoint.new
    options = default_options(interval: 60, endpoint_retry: 0.02)
    p = Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN), known, processor(transmitter), options: options)
    p.start
    begin
      during(duration: 0.1, what: "no poll without an endpoint") { transmitter.poll_requests.zero? }
      known.url = transmitter.poll_url
      eventually(timeout: 2, what: "a poll within the endpoint retry") { transmitter.poll_requests.positive? }
    ensure
      p.stop
    end
  end

  def test_wake_up_ends_the_pause_and_polls_at_once
    transmitter = TestTransmitter.new
    p = poller_with(transmitter, processor(transmitter), default_options(interval: 60))
    p.start
    begin
      eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests == 1 }
      during(duration: 0.1, what: "the pause") { transmitter.poll_requests == 1 }
      p.wake_up
      eventually(timeout: 2, what: "the second poll") { transmitter.poll_requests == 2 }
    ensure
      p.stop
    end
  end

  def test_wake_up_does_nothing_while_the_poller_is_not_running
    transmitter = TestTransmitter.new
    poller(transmitter, Recorder.new).wake_up
    during(duration: 0.1, what: "no poll") { transmitter.poll_requests.zero? }
  end

  def test_reports_failed_poll_request
    transmitter = TestTransmitter.new
    p = poller(transmitter, Recorder.new)
    transmitter.set_available(false)
    error = assert_raises(PollError) { p.poll_now }

    assert_match(/503/, error.message)
    refute_nil p.last_poll_at
    assert_nil p.last_successful_poll_at
    assert_includes p.last_poll_error, "503"
    transmitter.set_available(true)
    p.poll_now

    assert_nil p.last_poll_error, "recovered"
  end

  # not in the Python suite: a request that got no response fails the poll with its cause
  def test_reports_poll_request_without_a_response_with_its_cause
    transmitter = TestTransmitter.new
    client = EasySsf::Testing.client_for(transmitter) do |request|
      raise Faraday::ConnectionFailed, "connection refused" if request.path.end_with?("/poll")
    end
    gauge = Gauge.new
    p = Poller.new(client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter), options: poller_options(metrics: gauge))
    error = assert_raises(PollError) { p.poll_now }

    assert_kind_of Faraday::ConnectionFailed, error.cause
    # text of somebody else, an HTTP client for instance, is named by its type and not quoted,
    # and the endpoint is one the transmitter provides: it is not named at all
    assert_equal "Poll request failed: Faraday::ConnectionFailed", error.message
    assert_equal "Poll request failed", error.detail
    assert_equal [false], gauge.polls
    assert_equal "Poll request failed: Faraday::ConnectionFailed", p.last_poll_error
  end

  def test_acknowledgements_wait_in_the_store_until_a_request_carried_them
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = poller_options(ack_store: store, transmitter: transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    jti = queue(transmitter)
    p.poll_now

    assert_equal [jti], transmitter.acknowledged_sets
    assert_equal 0, store.size(transmitter.issuer), "empty"
    # an acknowledgement recorded by hand rides on the next request
    store.record(transmitter.issuer, PendingAck.ack("manual"))

    assert_equal 1, p.pending_ack_count, "pending"
    transmitter.set_available(false)
    assert_raises(PollError) { p.poll_now }
    assert_equal 1, p.pending_ack_count, "kept after a failed request"
    transmitter.set_available(true)
    p.poll_now

    assert_equal 0, p.pending_ack_count, "delivered"
    assert_equal ["manual"], Claims.strings(transmitter.last_poll_request["ack"]), "delivered with the fetch"
  end

  def test_acknowledgements_are_sent_in_batches
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = poller_options(ack_store: store, max_ack_batch: 2, transmitter: transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    %w[a b c].each { |jti| store.record(transmitter.issuer, PendingAck.ack(jti)) }
    p.poll_now

    assert_equal 1, Claims.strings(transmitter.last_poll_request["ack"]).size,
                 "two with the fetch, the third with the acknowledging request"
    assert_equal 0, p.pending_ack_count, "all delivered"
  end

  def test_pending_acknowledgements_are_a_gauge
    transmitter = TestTransmitter.new
    gauge = Gauge.new
    p = poller_with(transmitter, processor(transmitter), poller_options(metrics: gauge))
    queue(transmitter)
    p.poll_now

    assert_equal [1, 0], gauge.values
    assert_equal [true, true], gauge.polls, "the fetch and the acknowledging request"
  end

  def test_stop_flushes_the_pending_acknowledgements
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = default_options(ack_store: store, transmitter: transmitter.issuer, interval: 60)
    p = poller_with(transmitter, processor(transmitter), options)
    p.start
    eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests == 1 }
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    p.stop

    assert_equal ["owed"], Claims.strings(transmitter.last_poll_request["ack"])
    assert_equal 0, transmitter.last_poll_request["maxEvents"]
    assert_equal 0, store.size(transmitter.issuer), "flushed"
  end

  # not in the Python suite: without flush_on_stop the acknowledgements stay for the next start
  def test_stop_keeps_the_pending_acknowledgements_when_it_is_not_to_flush_them
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = default_options(ack_store: store, transmitter: transmitter.issuer, interval: 60, flush_on_stop: false)
    p = poller_with(transmitter, processor(transmitter), options)
    p.start
    eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests == 1 }
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    p.stop

    assert_equal 1, transmitter.poll_requests
    assert_equal 1, store.size(transmitter.issuer), "still owed"
  end

  def test_long_poll_is_held_until_a_set_arrives
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(10)
    recorder = Recorder.new
    options = default_options(long_polling_hold: 10, interval: 60)
    p = poller_with(transmitter, processor(transmitter, recorder), options)

    assert_predicate p, :long_polling?
    p.start
    begin
      eventually(timeout: 2, what: "the held request") { transmitter.poll_requests == 1 }

      assert_same false, transmitter.last_poll_request["returnImmediately"], "held"
      during(duration: 0.15, what: "held") { recorder.count < 1 }
      queue(transmitter)
      eventually(timeout: 2, what: "the SET") { recorder.count == 1 }
      eventually(timeout: 2, what: "the acknowledgement with the next held request") do
        transmitter.acknowledged_sets.size == 1
      end
    ensure
      p.stop
    end
  end

  def test_long_poll_against_a_transmitter_that_answers_at_once_waits_the_interval
    transmitter = TestTransmitter.new
    p = poller_with(transmitter, processor(transmitter), default_options(long_polling_hold: 10, interval: 60))
    p.start
    begin
      eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests == 1 }
      during(duration: 0.3, what: "no tight loop") { transmitter.poll_requests == 1 }
    ensure
      p.stop
    end
  end

  # Python cancels the task of the poller, which closes the request. Here stop sets a flag the
  # request carries as request.options.context[:cancelled], and the transport that holds the
  # long poll, the in-process adapter of the test transmitter, asks it and gives the request up.
  # What the request ends with then is neither a failed poll nor an error of the transmitter.
  def test_stop_cancels_a_held_long_poll
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(30)
    gauge = Gauge.new
    p = poller_with(transmitter, processor(transmitter), default_options(long_polling_hold: 30, metrics: gauge))
    p.start
    eventually(timeout: 2, what: "the held request") { transmitter.poll_requests == 1 }
    started = monotonic
    p.stop

    assert_operator monotonic - started, :<, 2, "stop returned before the hold elapsed"
    refute_predicate p, :running?
    assert_nil p.last_poll_error, "a request that stop ended is no failure of the transmitter"
    assert_empty gauge.polls
    assert_equal 1, transmitter.poll_requests, "no request after the one that was given up"
  end

  # not in the Python suite: a transport that does not ask the probe (every real adapter) is not
  # interrupted; stop waits for the response and the poller ends without another request
  def test_stop_waits_for_a_long_poll_the_transport_does_not_give_up
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(30)
    held = Queue.new
    client = EasySsf::Testing.client_for(transmitter) do |request|
      # the request reaches the transmitter without the probe, as it would a real socket
      if request.path.end_with?("/poll") && request.json["returnImmediately"] == false
        held << true
        transmitter.handle(request.with(context: {}))
      end
    end
    p = Poller.new(client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter), options: default_options(long_polling_hold: 30))
    p.start
    held.pop
    eventually(timeout: 2, what: "the held request") { transmitter.poll_requests == 1 }
    stopping = Thread.new { p.stop }
    during(duration: 0.1, what: "stop waits for the request") { stopping.alive? }
    transmitter.release_polls
    stopping.join(5)

    refute_predicate stopping, :alive?, "stop returned once the transmitter answered"
    refute_predicate p, :running?
    assert_equal 1, transmitter.poll_requests
    assert_nil p.last_poll_error
  end

  def test_poll_now_asks_for_an_immediate_answer_even_when_long_polling
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(30)
    p = poller_with(transmitter, processor(transmitter), default_options(long_polling_hold: 30))
    started = monotonic
    p.poll_now

    assert_operator monotonic - started, :<, 2, "not held"
    assert_same true, transmitter.last_poll_request["returnImmediately"], "immediate"
  end

  # not in the Python suite, where one event loop runs one poll at a time by construction: a
  # poll_now while the thread of the poller holds a long poll returns at once
  def test_poll_now_returns_at_once_while_a_poll_is_in_progress
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(30)
    p = poller_with(transmitter, processor(transmitter), default_options(long_polling_hold: 30))
    p.start
    begin
      eventually(timeout: 2, what: "the held request") { transmitter.poll_requests == 1 }

      assert_equal 0, p.poll_now
      assert_equal 1, transmitter.poll_requests
    ensure
      p.stop
    end
  end

  # not in the Python suite: the initial delay holds the first poll back and ends with stop
  def test_stop_ends_the_initial_delay
    transmitter = TestTransmitter.new
    p = poller_with(transmitter, processor(transmitter), default_options(initial_delay: 60))
    p.start
    during(duration: 0.05, what: "no poll during the initial delay") { transmitter.poll_requests.zero? }
    p.wake_up
    during(duration: 0.05, what: "a wake-up does not end the initial delay") { transmitter.poll_requests.zero? }
    started = monotonic
    p.stop

    assert_operator monotonic - started, :<, 2
    refute_predicate p, :running?
    assert_equal 0, transmitter.poll_requests
  end

  # -- SsfPollerRateLimitTests ---------------------------------------------------------------------------

  # A client that answers the poll endpoint with a canned response, everything else goes to the
  # transmitter; the rate limiting transport of the Python tests.
  def rate_limited(transmitter, status, retry_after)
    EasySsf::Testing.client_for(transmitter) do |request|
      next nil unless request.path.end_with?("/poll")

      [status, retry_after.nil? ? {} : { "Retry-After" => retry_after }, ""]
    end
  end

  # For how many seconds the poller is paused after the poll endpoint answered as given.
  def paused_after(status, retry_after, options)
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    p = Poller.new(rate_limited(transmitter, status, retry_after), FixedToken.new(ACCESS_TOKEN),
                   EasySsf.fixed_poll_endpoint(transmitter.poll_url), processor(transmitter),
                   options: options.with(clock: clock))
    assert_raises(PollError) { p.poll_now }
    resumes = p.paused_until
    resumes.nil? ? 0 : resumes - clock.now
  end

  def test_pauses_for_retry_after
    assert_equal 120, paused_after(429, "120", poller_options)
    assert_equal 60, paused_after(503, "60", poller_options)
    # a date instead of seconds is treated like no header
    assert_equal 0, paused_after(429, "Wed, 21 Oct 2026 07:28:00 GMT", poller_options)
  end

  def test_polls_again_at_the_regular_interval_after_429_without_retry_after_by_default
    assert_equal 0, paused_after(429, nil, poller_options)
  end

  def test_pauses_for_the_fallback_after_429_without_retry_after
    assert_equal 90, paused_after(429, nil, poller_options(rate_limit_fallback: 90))
  end

  def test_fallback_does_not_apply_to_503_without_retry_after
    assert_equal 0, paused_after(503, nil, poller_options(rate_limit_fallback: 90))
  end

  def test_pause_is_capped_at_the_maximum
    assert_equal 300, paused_after(429, "3600", poller_options(max_pause: 300))
  end

  def test_paused_poller_skips_polls_until_the_pause_is_over
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    p = Poller.new(rate_limited(transmitter, 429, "60"), FixedToken.new(ACCESS_TOKEN),
                   EasySsf.fixed_poll_endpoint(transmitter.poll_url), processor(transmitter),
                   options: poller_options(clock: clock))
    assert_raises(PollError) { p.poll_now }
    assert_equal 0, p.poll_now, "skipped while paused"
    refute_nil p.paused_until
    clock.advance(61)

    assert_nil p.paused_until
    assert_raises(PollError) { p.poll_now }
  end

  # not in the Python suite: the thread of a paused poller waits for the pause rather than the
  # interval, a wake-up finds the pause still on, and stop ends the wait
  def test_running_poller_waits_for_the_pause_the_transmitter_asked_for_and_stop_ends_it
    transmitter = TestTransmitter.new
    requests = Queue.new
    client = EasySsf::Testing.client_for(transmitter) do |request|
      next nil unless request.path.end_with?("/poll")

      requests << true
      [429, { "Retry-After" => "60" }, ""]
    end
    p = Poller.new(client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter), options: poller_options(interval: 0.02))
    p.start
    eventually(timeout: 2, what: "the pause") { !p.paused_until.nil? }
    during(duration: 0.1, what: "no poll while paused, whatever the interval") { requests.size == 1 }
    p.wake_up
    during(duration: 0.05, what: "no poll after a wake-up while paused") { requests.size == 1 }
    started = monotonic
    p.stop

    assert_operator monotonic - started, :<, 2, "stop ended the pause"
    refute_predicate p, :running?
    assert_includes p.last_poll_error, "429"
  end

  def test_in_memory_poll_ack_store_keeps_acknowledgements_and_errors_in_order_per_issuer
    store = InMemoryPollAckStore.new
    store.record("a", PendingAck.ack("1"))
    store.record("a", PendingAck.ack_error("2", ErrorCode::INVALID_REQUEST, "bad"))
    store.record("b", PendingAck.ack("3"))
    pending = store.pending("a", 10)

    assert_equal %w[1 2], pending.map(&:jti)
    refute_predicate pending[0], :error?
    assert_predicate pending[1], :error?
    assert_equal ErrorCode::INVALID_REQUEST, pending[1].error
    assert_equal "bad", pending[1].description
    assert_equal 1, store.pending("a", 1).size, "limit"
    assert_equal 2, store.pending("a", -1).size, "no limit"
    assert_equal 1, store.size("b")
    assert_equal 0, store.size("c")
    # recording the same SET again changes nothing
    store.record("a", PendingAck.ack_error("1", ErrorCode::INVALID_REQUEST, ""))
    pending = store.pending("a", 10)

    assert_equal 2, pending.size
    refute_predicate pending[0], :error?, "unchanged"
    # removes what the transmitter received
    store.remove("a", %w[1 x])
    pending = store.pending("a", 10)

    assert_equal ["2"], pending.map(&:jti), "removed"
    store.remove("unknown", ["1"])
  end

  # not in the Python suite, whose store lives on one event loop: the store is used by the thread
  # of the poller and its callers at once
  def test_in_memory_poll_ack_store_is_safe_for_concurrent_use
    store = InMemoryPollAckStore.new
    Array.new(8) do |thread|
      Thread.new do
        50.times do |index|
          store.record("a", PendingAck.ack("#{thread}-#{index}"))
          store.record("a", PendingAck.ack("shared-#{index}"))
          store.pending("a", 10)
        end
      end
    end.each(&:join)

    assert_equal 450, store.size("a")
    assert_equal 450, store.pending("a", -1).map(&:jti).uniq.size
  end

  # There is no context to cancel and no task here (the Go test cancels the context of Start, the
  # Python test stops the task): stop ends the thread of start, and start works again.
  def test_poller_starts_again_after_the_context_of_start_was_cancelled
    transmitter = TestTransmitter.new
    p = poller(transmitter, Recorder.new)
    p.start

    assert_predicate p, :running?
    p.stop
    eventually(what: "the poller to end") { !p.running? }
    p.start

    assert_predicate p, :running?, "not started again"
    p.stop

    refute_predicate p, :running?, "not stopped"
  end

  def test_poller_refuses_poll_endpoint_the_policy_forbids
    transmitter = TestTransmitter.new
    insecure = "http://transmitter.example/realms/test/ssf/poll"
    p = Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(insecure),
                   processor(transmitter, Recorder.new), options: poller_options)
    error = assert_raises(UriPolicyError) { p.poll_now }

    assert_match(/https/, error.message)
    assert_equal 0, transmitter.poll_requests
  end

  def test_does_not_flush_acknowledgements_on_stop_to_a_poll_endpoint_without_tls
    # the stream moved to plain http after the acknowledgements were recorded
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = poller_options(ack_store: store, transmitter: transmitter.issuer)
    insecure = transmitter.poll_url.sub("https://", "http://")
    p = Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN), -> { insecure }, processor(transmitter),
                   options: options)
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    p.stop

    assert_equal 0, transmitter.poll_requests, "the access token stayed home"
    assert_equal 1, store.size(transmitter.issuer), "still owed"
  end

  def test_poller_refuses_options_out_of_range
    transmitter = TestTransmitter.new

    [
      { interval: 0 }, { max_events: 0 }, { max_ack_batch: 0 }, { max_pause: 0 }, { endpoint_retry: 0 },
      { long_polling_hold: -1 }
    ].each do |bad|
      assert_raises(ArgumentError, bad.inspect) do
        poller_with(transmitter, processor(transmitter), EasySsf.default_poller_options.with(**bad))
      end
    end
    p = poller_with(transmitter, processor(transmitter), EasySsf.default_poller_options)

    refute_nil p.options.ack_store
    refute_nil p.options.metrics
    refute_predicate p, :long_polling?
    # not in the Python suite, where the type checker says it: the endpoint is a callable
    assert_raises(ArgumentError) do
      Poller.new(transmitter.client, nil, transmitter.poll_url, processor(transmitter))
    end
  end

  # not in the Python suite (there with the receiver): the options of a poll configuration
  def test_poller_options_of_a_poll_configuration
    config = PollConfig.new
    config.interval = 7
    config.initial_delay = 2
    config.max_events = 5
    config.long_polling_hold = 20
    config.rate_limit.fallback_backoff = 90
    config.rate_limit.max_backoff = 120
    options = PollerOptions.from_config(config)

    assert_equal [7, 2, 5, 0, 90, 120],
                 [options.interval, options.initial_delay, options.max_events, options.long_polling_hold,
                  options.rate_limit_fallback, options.max_pause]
    refute_predicate options, :long_polling?
    assert_predicate options, :flush_on_stop
    config.long_polling = true
    options = PollerOptions.from_config(config)

    assert_equal 20, options.long_polling_hold
    assert_predicate options, :long_polling?
  end

  def test_rejected_access_token_is_not_sent_again_when_there_is_no_other
    transmitter = TestTransmitter.new
    # a configured token the transmitter no longer accepts; the Authorizers pass an invalidate
    # on, which a fixed token has no use for
    stale = Authorizers.new(BearerToken.new(FixedToken.new("stale")))
    p = Poller.new(transmitter.client, stale, EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter), options: poller_options)
    before = transmitter.requests
    raised = assert_raises(PollError) { p.poll_now }

    assert_includes raised.message, "401"
    assert_equal 1, transmitter.requests - before, "the same token was sent once"
  end

  def poll_path(transmitter)
    URI.parse(transmitter.poll_url).path
  end

  def test_response_that_is_not_a_poll_response_fails_the_poll
    ['{"sets": []}', '{"sets": "none"}', "{}", "", "   ", "[]", '"sets"', "<html>", '{"sets": null}'].each do |body|
      transmitter = TestTransmitter.new
      transmitter.publish_document(poll_path(transmitter), body)
      p = poller(transmitter, Recorder.new)
      raised = assert_raises(PollError, body) { p.poll_now }

      assert_includes raised.message, "RFC 8936", body
      refute_nil p.last_poll_error, body
      assert_nil p.last_successful_poll_at, "does not look like a successful poll: #{body}"
    end
  end

  def test_empty_sets_object_is_a_poll_without_sets
    transmitter = TestTransmitter.new
    transmitter.publish_document(poll_path(transmitter), '{"sets": {}}')
    p = poller(transmitter, Recorder.new)

    assert_equal 0, p.poll_now
    assert_nil p.last_poll_error
    refute_nil p.last_successful_poll_at
  end

  def test_empty_response_counts_as_no_sets_only_where_the_receiver_was_told_so
    # a sets member that is no object fails the poll in any case
    ['{"sets": []}', '{"sets": "none"}', "[]"].each do |body|
      transmitter = TestTransmitter.new
      transmitter.publish_document(poll_path(transmitter), body)
      options = poller_options(allow_empty_response: true)

      assert_raises(PollError, body) { poller_with(transmitter, processor(transmitter), options).poll_now }
    end
    ["", "{}", '{"moreAvailable": false}'].each do |body|
      transmitter = TestTransmitter.new
      transmitter.publish_document(poll_path(transmitter), body)
      log = StringIO.new
      options = poller_options(allow_empty_response: true, logger: Logger.new(log))
      p = poller_with(transmitter, processor(transmitter), options)

      assert_equal 0, p.poll_now, body
      assert_equal 0, p.poll_now, body
      assert_nil p.last_poll_error, body
      assert_equal 1, log.string.scan("RFC 8936").size, "logged once"
    end
  end

  def test_allow_empty_response_comes_from_the_configuration
    assert_equal false, PollerOptions.from_config(PollConfig.new).allow_empty_response # rubocop:disable Minitest/RefuteFalse
    config = ReceiverConfig.from_hash({ "poll" => { "allow-empty-response" => true } })

    assert_equal true, PollerOptions.from_config(config.poll).allow_empty_response # rubocop:disable Minitest/AssertTruthy
  end

  def test_acknowledgements_stay_pending_when_the_response_is_not_a_poll_response
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    p = poller_with(transmitter, processor(transmitter),
                    poller_options(ack_store: store, transmitter: transmitter.issuer))
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    transmitter.publish_document(poll_path(transmitter), "{}")

    assert_raises(PollError) { p.poll_now }
    assert_equal 1, store.size(transmitter.issuer), "nothing tells that the transmitter took the acknowledgement"
    transmitter.remove_document(poll_path(transmitter))
    p.poll_now

    assert_equal 0, store.size(transmitter.issuer), "sent again"
  end

  def test_stop_flushes_the_pending_acknowledgements_of_several_batches
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    options = default_options(ack_store: store, transmitter: transmitter.issuer, max_ack_batch: 2)
    p = poller_with(transmitter, processor(transmitter), options)
    %w[a b c d e].each { |jti| store.record(transmitter.issuer, PendingAck.ack(jti)) }
    p.stop

    assert_equal 0, store.size(transmitter.issuer)
    assert_equal 3, transmitter.poll_requests
  end

  # Fails or ignores what it is told to.
  class FailingAckStore < EasySsf::InMemoryPollAckStore
    attr_accessor :fail_size, :fail_record_of

    def initialize(keep_all: false)
      super()
      @fail_size = false
      @keep_all = keep_all
      @fail_record_of = nil
    end

    def size(issuer)
      raise "the database is shutting down" if @fail_size

      super
    end

    def remove(issuer, jtis)
      super unless @keep_all
    end

    def record(issuer, ack)
      raise "the store fails on this SET" if @fail_record_of == ack.jti

      super
    end
  end

  def test_stop_does_not_fail_when_the_ack_store_does
    transmitter = TestTransmitter.new
    store = FailingAckStore.new
    p = poller_with(transmitter, processor(transmitter), poller_options(ack_store: store))
    p.start
    eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests >= 1 }
    store.fail_size = true
    p.stop

    refute_predicate p, :running?
  end

  def test_stop_gives_up_flushing_when_the_transmitter_does_not_take_the_acknowledgements
    transmitter = TestTransmitter.new
    store = FailingAckStore.new(keep_all: true)
    p = poller_with(transmitter, processor(transmitter),
                    default_options(ack_store: store, transmitter: transmitter.issuer))
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    started = monotonic
    p.stop

    assert_equal 1, transmitter.poll_requests
    assert_operator monotonic - started, :<, 2
  end

  # Runs the block with another EasySsf::FLUSH_TIME, what +monkeypatch.setattr+ does in the
  # Python test.
  def with_flush_time(seconds)
    original = EasySsf::FLUSH_TIME
    EasySsf.send(:remove_const, :FLUSH_TIME)
    EasySsf.const_set(:FLUSH_TIME, seconds)
    yield
  ensure
    EasySsf.send(:remove_const, :FLUSH_TIME)
    EasySsf.const_set(:FLUSH_TIME, original)
  end

  # The first half of the Python test cancels the +stop+ of the caller, which a thread cannot do
  # with a method that is under way; left is the second half: the flush ends by itself when its
  # time is over, whatever the timeout of a request.
  def test_requests_of_the_flush_on_stop_are_given_the_time_the_stop_has_left
    transmitter = TestTransmitter.new
    store = InMemoryPollAckStore.new
    timeouts = []
    # a transmitter that does not answer
    silent = EasySsf::Testing.client_for do |request|
      timeouts << request.timeout
      sleep(request.timeout)
      raise Faraday::TimeoutError, "never answered"
    end
    options = default_options(ack_store: store, transmitter: transmitter.issuer, timeout: 60)
    p = Poller.new(silent, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter), options: options)
    store.record(transmitter.issuer, PendingAck.ack("owed"))
    started = monotonic
    with_flush_time(0.05) { p.stop }

    assert_operator monotonic - started, :<, 2, "the shutdown was held up"
    assert_equal 1, timeouts.size
    assert_operator timeouts.first, :<=, 0.05, "the request was given the time the flush had left"
    assert_equal 1, store.size(transmitter.issuer), "still owed"
  end

  def test_long_poll_waits_the_interval_when_no_set_could_be_settled
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(10)
    failing = ->(_context) { raise "the handler is down" }
    p = poller_with(transmitter, processor(transmitter, failing), default_options(long_polling_hold: 10, interval: 60))
    # the transmitter returns the SET at once, with every request
    queue(transmitter)
    p.start
    begin
      eventually(timeout: 2, what: "the first poll") { transmitter.poll_requests == 1 }
      during(duration: 0.3, what: "no tight loop") { transmitter.poll_requests == 1 }

      assert_nil p.last_poll_error, "a failing handler is expected to recover"
    ensure
      p.stop
    end
  end

  def test_set_the_ack_store_fails_on_does_not_keep_the_others_from_being_handled
    transmitter = TestTransmitter.new
    store = FailingAckStore.new
    recorder = Recorder.new
    p = poller_with(transmitter, processor(transmitter, recorder),
                    poller_options(ack_store: store, transmitter: transmitter.issuer))
    first = queue(transmitter)
    second = queue(transmitter)
    third = queue(transmitter)
    store.fail_record_of = second

    assert_operator p.poll_now, :>=, 3
    assert_equal 3, recorder.count
    assert_includes p.last_poll_error.to_s, second, "the poll succeeded and tells about the SET"
    refute_nil p.last_successful_poll_at
    assert_equal [first, third].sort, transmitter.acknowledged_sets.sort
    # once the store works again the SET is delivered again, skipped as a duplicate and acknowledged
    store.fail_record_of = nil
    p.poll_now

    assert_nil p.last_poll_error
    assert_equal 3, transmitter.acknowledged_sets.size
    assert_equal 3, recorder.count
  end

  # Fails to claim the SET with the given jti.
  class FailingDedupStore < EasySsf::InMemoryJtiDedupStore
    attr_accessor :jti

    def claim(token)
      raise "the dedup store fails on this SET" if token.jti == @jti

      super
    end
  end

  def test_set_a_store_fails_on_does_not_fail_the_poll_and_shows_in_its_last_error
    transmitter = TestTransmitter.new
    store = FailingDedupStore.new(10)
    recorder = Recorder.new
    failing = Processor.new(verifier(transmitter), dedup_store: store, options: ProcessorOptions.new(logger: quiet))
                       .add_handler(recorder)
    p = poller_with(transmitter, failing, poller_options)
    first = queue(transmitter)
    second = queue(transmitter)
    store.jti = first

    assert_equal 2, p.poll_now
    assert_equal 1, recorder.count
    assert_equal [second], transmitter.acknowledged_sets
    assert_includes p.last_poll_error.to_s, first
  end

  # acknowledgements and reports a store cannot keep

  # An acknowledgement store as a database is one: it fails on a +jti+ its column cannot keep,
  # an empty one included, which Oracle Database takes for NULL, and on a description with what
  # PostgreSQL keeps in no text column.
  class StoreWithAColumnForTheJti < EasySsf::InMemoryPollAckStore
    def record(issuer, ack)
      [ack.jti, ack.description].compact.each do |text|
        raise ArgumentError, "the database does not keep that text" if
          text.include?("\u0000") || !EasySsf::Unicode.well_formed?(text)
      end
      raise ArgumentError, "value too long for type character varying(255)" if ack.jti.length > 255
      raise ArgumentError, "ORA-01400: cannot insert NULL into the column of the jti" if ack.jti.empty?

      super
    end
  end

  def strict_poller(transmitter, recorder, **)
    poller_with(transmitter, processor(transmitter, recorder),
                poller_options(ack_store: StoreWithAColumnForTheJti.new, **))
  end

  def queue_with_jti(transmitter, jti)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set(transmitter.sign_set(claims.merge("jti" => jti)))
    jti
  end

  def reported(transmitter)
    transmitter.reported_errors.to_h { |error| [error.jti, error] }
  end

  def test_set_with_a_jti_the_ack_store_cannot_keep_is_reported_and_not_delivered_again
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = strict_poller(transmitter, recorder)
    oversized = queue_with_jti(transmitter, "j" * 256)
    # a SET listed under a key that is not its jti is reported under that key, which is as long
    # as the transmitter likes
    oversized_key = "k" * 300
    transmitter.queue_set_with_jti(oversized_key, transmitter.set("CaepSessionRevoked", alice(transmitter)))
    fine = queue(transmitter)

    assert_equal 3, p.poll_now
    assert_equal 1, recorder.count
    assert_equal [fine], transmitter.acknowledged_sets
    assert_equal [oversized, oversized_key].sort, reported(transmitter).keys.sort
    assert_equal ErrorCode::INVALID_REQUEST, reported(transmitter)[oversized].code
    assert_nil p.last_poll_error
    assert_equal 0, p.pending_ack_count
    # nothing is delivered again
    assert_equal 0, p.poll_now
  end

  # Changed: the json gem refuses a document with an escaped surrogate that has no pair (RFC
  # 8259, section 8.2) as a whole and cannot write one either, so the SET cannot be reported
  # under the key it came with, as the Java and the Python library do. The poller reads the rest
  # of the response: the other SETs are handled and acknowledged, the one under the key that is
  # not Unicode is neither handled nor reported and comes again.
  def test_set_listed_under_a_key_that_is_not_unicode_does_not_keep_the_others_from_being_handled
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    fine = transmitter.set("CaepSessionRevoked", alice(transmitter))
    fine_jti = EasySsf::Testing.claims_of(fine)["jti"]
    polls = []
    client = EasySsf::Testing.client_for(transmitter) do |request|
      next nil unless request.path.end_with?("/poll")

      polls << JSON.parse(request.body)
      sets = polls.length == 1 ? %({"\\uD800": "a.b.c", #{fine_jti.to_json}: #{fine.to_json}}) : "{}"
      [200, { "content-type" => "application/json" }, %({"sets": #{sets}})]
    end
    log = StringIO.new
    p = Poller.new(client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter, recorder),
                   options: poller_options(ack_store: StoreWithAColumnForTheJti.new, logger: Logger.new(log)))

    assert_equal 2, p.poll_now, "both SETs were fetched"
    assert_equal 1, recorder.count
    assert_equal [fine_jti], polls.last["ack"]
    refute polls.last.key?("setErrs")
    assert_includes log.string, "not Unicode"
    assert_nil p.last_poll_error
    assert_equal 0, p.pending_ack_count
  end

  # Ruby only: what the poller reads a refused response with
  def test_lone_surrogate_escapes_are_replaced_and_pairs_and_escaped_backslashes_are_kept
    replaced = EasySsf::Unicode.without_lone_surrogates('{"a\\uD800": "\\uD83D\\uDE00 \\\\uD800 \\udc00x"}')

    assert_equal({ "a\uFFFD" => "\u{1F600} \\uD800 \uFFFDx" }, JSON.parse(replaced))
  end

  def test_report_of_a_set_listed_under_another_jti_does_not_carry_what_a_store_cannot_keep
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = strict_poller(transmitter, recorder)
    # the key is fine, so the report goes to the store, and its description names the jti of the
    # SET, which holds U+0000. Left out: the SET whose jti is not Unicode, whose payload the
    # check before the verifier cannot read here, so that its jti is not compared with the key
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set_with_jti("listed-1", transmitter.sign_set(claims.merge("jti" => "order-\u0000-1")))
    fine = queue(transmitter)

    assert_equal 2, p.poll_now
    assert_equal 1, recorder.count
    assert_equal [fine], transmitter.acknowledged_sets
    errors = reported(transmitter)

    assert_equal ["listed-1"], errors.keys
    assert_equal ErrorCode::INVALID_REQUEST, errors["listed-1"].code
    assert_includes errors["listed-1"].description, "order-\uFFFD-1"
    assert_includes errors["listed-1"].description, "listed-1"
    refute_includes errors["listed-1"].description, "\u0000"
    assert_nil p.last_poll_error
    assert_equal 0, p.pending_ack_count
    assert_equal 0, p.poll_now
  end

  def test_set_listed_under_an_empty_key_is_reported_and_not_delivered_again
    transmitter = TestTransmitter.new
    store = StoreWithAColumnForTheJti.new
    p = strict_poller(transmitter, Recorder.new, ack_store: store)
    transmitter.queue_set_with_jti("", "not-a-set")

    assert_equal 1, p.poll_now
    assert_equal [""], reported(transmitter).keys
    # Oracle Database takes an empty string for NULL: the store is not asked
    assert_equal 0, store.size(transmitter.issuer)
    assert_equal 0, p.poll_now
  end

  def test_set_with_a_jti_that_holds_nul_is_reported_and_not_delivered_again
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = strict_poller(transmitter, recorder)
    # Unicode, and written as \u0000 in JSON, but PostgreSQL keeps it in no text column
    nul = queue_with_jti(transmitter, "order-\u0000-1")
    fine = queue(transmitter)

    assert_equal 2, p.poll_now
    assert_equal 1, recorder.count
    assert_equal [fine], transmitter.acknowledged_sets
    assert_equal [nul], reported(transmitter).keys
    assert_equal ErrorCode::INVALID_REQUEST, reported(transmitter)[nul].code
    assert_nil p.last_poll_error
    assert_equal 0, p.pending_ack_count
    assert_equal 0, p.poll_now
  end

  # Makes the transmitter unavailable once it handled a SET, until it is told otherwise.
  class GoingAway < Recorder
    attr_writer :stay

    def initialize(transmitter)
      super()
      @transmitter = transmitter
      @stay = false
    end

    def handle(context)
      super
      @transmitter.set_available(false) unless @stay
    end
  end

  def test_report_the_poller_keeps_itself_is_not_sent_to_another_endpoint
    transmitter = TestTransmitter.new
    other = TestTransmitter.new(host: "other.example")
    endpoint = KnownEndpoint.new
    endpoint.url = transmitter.poll_url
    going_away = GoingAway.new(transmitter)
    p = Poller.new(EasySsf::Testing.client_for(transmitter, other), FixedToken.new(ACCESS_TOKEN), endpoint,
                   processor(transmitter, going_away),
                   options: poller_options(ack_store: StoreWithAColumnForTheJti.new))
    oversized = queue_with_jti(transmitter, "j" * 256)
    fine = queue(transmitter)
    # the SETs are handled, the request that acknowledges them fails
    assert_raises(PollError) { p.poll_now }
    assert_equal 2, p.pending_ack_count
    going_away.stay = true

    # the endpoint changes: what waits for the first transmitter is not for the second one,
    # neither what is in the store nor what the poller keeps itself
    endpoint.url = other.poll_url

    assert_equal 0, p.pending_ack_count
    assert_equal 0, p.poll_now
    assert_equal 1, other.poll_requests
    refute other.last_poll_request.key?("ack")
    refute other.last_poll_request.key?("setErrs")
    assert_empty other.reported_errors

    # and it still waits for the first one
    transmitter.set_available(true)
    endpoint.url = transmitter.poll_url

    assert_equal 2, p.pending_ack_count
    assert_equal 0, p.poll_now
    assert_equal [oversized], reported(transmitter).keys
    assert_equal [fine], transmitter.acknowledged_sets
    assert_equal 0, p.pending_ack_count
  end

  def test_reports_the_poller_keeps_itself_are_bounded_for_all_endpoints_together_and_the_one_polled_now_goes_first
    transmitter = TestTransmitter.new
    other = TestTransmitter.new(host: "other.example")
    endpoint = KnownEndpoint.new
    endpoint.url = transmitter.poll_url
    going_away = GoingAway.new(transmitter)
    p = Poller.new(EasySsf::Testing.client_for(transmitter, other), FixedToken.new(ACCESS_TOKEN), endpoint,
                   processor(transmitter, going_away),
                   options: poller_options(ack_store: StoreWithAColumnForTheJti.new, max_events: 200))
    oversized = Array.new(100) { |i| queue_with_jti(transmitter, "#{"j" * 256}#{format("%03d", i)}") }
    queue(transmitter)
    assert_raises(PollError) { p.poll_now }
    # 100 reports the poller keeps itself and an acknowledgement in the store
    assert_equal 101, p.pending_ack_count
    going_away.stay = true

    # a SET of the other endpoint whose report the store cannot keep either: it is not issued by
    # the transmitter the poller verifies for, and it takes the place of the oldest report that
    # waits for the first endpoint
    endpoint.url = other.poll_url
    strange = "s" * 256
    claims = other.set_claims("CaepSessionRevoked", alice(other))
    other.queue_set(other.sign_set(claims.merge("jti" => strange)))

    assert_equal 1, p.poll_now
    assert_equal [strange], reported(other).keys

    # the first endpoint gets the 99 that are left, and delivers the SET whose report made room
    # again, which is reported then
    transmitter.set_available(true)
    endpoint.url = transmitter.poll_url

    assert_equal 100, p.pending_ack_count
    assert_equal 1, p.poll_now
    assert_equal oversized.sort, reported(transmitter).keys.sort
    assert_equal 0, p.poll_now
  end

  def test_set_with_a_jti_too_long_to_report_is_not_settled_and_does_not_make_a_long_poll_spin
    transmitter = TestTransmitter.new
    transmitter.set_long_poll_hold(0.01)
    p = strict_poller(transmitter, Recorder.new, long_polling_hold: 5, interval: 3600)
    endless = queue_with_jti(transmitter, "j" * 8193)
    p.start
    begin
      eventually(timeout: 5, what: "the first poll") { transmitter.poll_requests >= 1 }
      # not reported, so the transmitter returns it at once with every request: the poller waits
      # its interval instead of asking again right away
      during(duration: 0.5, what: "no tight loop") { transmitter.poll_requests == 1 }

      refute reported(transmitter).key?(endless)
      assert_equal 0, p.pending_ack_count
    ensure
      p.stop
    end
  end

  def test_reports_the_poller_keeps_itself_are_bounded_and_the_rest_is_reported_later
    transmitter = TestTransmitter.new
    p = strict_poller(transmitter, Recorder.new, max_events: 200, max_ack_batch: 200)
    oversized = Array.new(101) { |i| queue_with_jti(transmitter, "#{"j" * 256}#{format("%03d", i)}") }
    # one response with all of them: 100 reports are kept and sent, the SET beyond is neither
    # reported nor settled
    assert_equal 101, p.poll_now
    assert_equal oversized.first(100).sort, reported(transmitter).keys.sort
    assert_equal 0, p.pending_ack_count
    # it comes back with the next poll and is reported then
    assert_equal 1, p.poll_now
    assert_equal 101, reported(transmitter).length
    assert_equal 0, p.poll_now
  end

  def test_reports_the_poller_keeps_itself_count_for_the_ack_batch_and_go_first
    transmitter = TestTransmitter.new
    p = strict_poller(transmitter, Recorder.new, max_ack_batch: 2)
    first = queue_with_jti(transmitter, "a" * 256)
    second = queue_with_jti(transmitter, "b" * 256)
    fine = [queue(transmitter), queue(transmitter)]

    assert_equal 4, p.poll_now
    # the one request that acknowledges right away carries a batch: the two reports a restart
    # would lose
    assert_equal [first, second].sort, transmitter.last_poll_request["setErrs"].keys.sort
    refute transmitter.last_poll_request.key?("ack")
    assert_empty transmitter.acknowledged_sets
    assert_equal 2, p.pending_ack_count

    assert_equal 0, p.poll_now
    assert_equal fine.sort, transmitter.acknowledged_sets.sort
    assert_equal 0, p.pending_ack_count
  end

  def test_stop_sends_the_reports_the_poller_keeps_itself
    transmitter = TestTransmitter.new
    p = strict_poller(transmitter, Recorder.new, max_ack_batch: 1, initial_delay: 3600)
    first = queue_with_jti(transmitter, "a" * 256)
    second = queue_with_jti(transmitter, "b" * 256)
    # a poll acknowledges right away with one request, which carries one batch
    assert_equal 2, p.poll_now
    assert_equal [first], reported(transmitter).keys
    assert_equal 1, p.pending_ack_count

    p.start
    p.stop

    assert_equal [first, second].sort, reported(transmitter).keys.sort
    assert_equal 0, p.pending_ack_count
  end

  def test_stop_does_not_flush_while_the_transmitter_asked_to_wait
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    requests = 0
    # the second poll request is answered with 429, every other one by the transmitter
    client = EasySsf::Testing.client_for(transmitter) do |request|
      next nil unless request.path.end_with?("/poll")

      requests += 1
      requests == 2 ? [429, { "retry-after" => "60" }, ""] : nil
    end
    p = Poller.new(client, FixedToken.new(ACCESS_TOKEN), EasySsf.fixed_poll_endpoint(transmitter.poll_url),
                   processor(transmitter, recorder), options: poller_options(initial_delay: 3600))
    queue(transmitter)
    # the SET is handled, and the request that acknowledges it is answered with 429
    failed = assert_raises(PollError) { p.poll_now }

    assert_includes failed.message, "429"
    assert_equal [1, 2], [recorder.count, requests]
    assert_equal 1, p.pending_ack_count

    p.start
    p.stop

    assert_equal 2, requests, "acknowledged although the transmitter asked to wait"
    assert_equal 1, p.pending_ack_count
  end

  def test_failed_poll_names_its_endpoint_without_the_query
    # a transmitter may put a token into the URL of its poll endpoint: it is not for the log, and
    # not for what shows the last error of the poller either
    transmitter = TestTransmitter.new
    log = StringIO.new
    logger = Logger.new(log, level: Logger::DEBUG)
    p = Poller.new(transmitter.client, FixedToken.new(ACCESS_TOKEN),
                   EasySsf.fixed_poll_endpoint("#{transmitter.poll_url}?token=s3cr3t"),
                   Processor.new(verifier(transmitter), options: ProcessorOptions.new(logger: logger)),
                   options: poller_options(logger: logger))
    transmitter.set_available(false)
    failed = assert_raises(PollError) { p.poll_now }
    p.start
    eventually(what: "the failed poll") { !p.last_poll_error.nil? }
    p.stop

    [failed.message, p.last_poll_error, log.string].each { |text| refute_includes text, "s3cr3t" }
    # the endpoint is one the transmitter provides: it is not named at all
    assert_equal "Poll request failed with status 503", p.last_poll_error
    refute_includes log.string, "transmitter.example"
  end
end
