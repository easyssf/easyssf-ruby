# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# +SsfSetProcessorTests+ of the Java library, +receiver/processor_test.go+ of the Go port,
# +tests/test_processor.py+ of the Python port (the revocation handler and the configured
# receiver have modules and tests of their own).
class ProcessorTest < Minitest::Test
  include EasySsf

  TestTransmitter = EasySsf::Testing::TestTransmitter
  ManualClock = EasySsf::Testing::ManualClock
  AUDIENCE = EasySsf::Testing::AUDIENCE
  PUSH = DeliveryMethod::PUSH
  POLL = DeliveryMethod::POLL

  # Counts the SETs it handled.
  class Recorder
    def initialize
      @lock = Mutex.new
      @contexts = []
    end

    def handle(context)
      @lock.synchronize { @contexts << context }
    end

    def contexts
      @lock.synchronize { @contexts.dup }
    end

    def count
      contexts.size
    end
  end

  class RecordingMetrics < NoopMetrics
    def initialize
      super
      @lock = Mutex.new
      @sets = []
      @events = []
    end

    def set_received(transmitter, delivery, outcome)
      @lock.synchronize { @sets << [transmitter, delivery, outcome] }
    end

    def event_handled(transmitter, event_type, delivery)
      @lock.synchronize { @events << [transmitter, event_type, delivery] }
    end

    def sets
      @lock.synchronize { @sets.dup }
    end

    def events
      @lock.synchronize { @events.dup }
    end
  end

  # Says every SET is in progress elsewhere.
  class InProgressStore < InMemoryJtiDedupStore
    def claim(_token)
      EasySsf::JtiClaim.new(state: EasySsf::JtiClaimState::IN_PROGRESS)
    end
  end

  class BrokenStore < InMemoryJtiDedupStore
    def claim(_token)
      raise IOError, "database down"
    end
  end

  # Counts the renewals and the ones that found the claim taken over.
  class CountingStore < InMemoryJtiDedupStore
    def initialize(...)
      super
      @counts = Mutex.new
      @renewals = 0
      @lost = 0
    end

    def renew(token, claim)
      renewed = super
      @counts.synchronize do
        @renewals += 1
        @lost += 1 if renewed.nil?
      end
      renewed
    end

    def renewals
      @counts.synchronize { @renewals }
    end

    def lost
      @counts.synchronize { @lost }
    end
  end

  # A store written against the earlier protocol: +processed+ returns nothing.
  class SilentStore < InMemoryJtiDedupStore
    def processed(token, claim)
      super
      nil
    end
  end

  # What a handler that is a "panic" in Go raises: not a RuntimeError.
  class Kaboom < StandardError; end

  def verifier(transmitter)
    keys = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    JwtVerifier.new(transmitter.issuer, keys, EasySsf.default_verifier_options.with(expected_audiences: [AUDIENCE]))
  end

  # Options that keep the expected failures of handlers and take-overs out of the output of the tests.
  def quiet(**)
    ProcessorOptions.new(logger: Logger.new(File::NULL), **)
  end

  def processor(transmitter, *handlers, options: quiet, &)
    Processor.new(verifier(transmitter), dedup_store: InMemoryJtiDedupStore.new(10), options: options)
             .add_handler(*handlers, &)
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  # The token of a SET as the store keys it.
  def token_of(encoded_set)
    token = EventToken.from_claims(EasySsf.unverified_payload(encoded_set))

    refute_nil token
    token
  end

  # Runs the block in a thread that hands on what it raises to +value+.
  def in_thread(&)
    thread = Thread.new(&)
    thread.report_on_exception = false
    thread
  end

  def eventually(...)
    Testing.eventually(...)
  end

  # the SETs that must not be handled

  def test_rejected_set_reaches_no_handler_and_is_counted_as_invalid
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    metrics = RecordingMetrics.new
    p = processor(transmitter, recorder, options: quiet(metrics: metrics))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"

    rejected = assert_raises(RejectedError) { p.process(transmitter.sign_set(claims), PUSH) }

    assert_equal ErrorCode::INVALID_AUDIENCE, rejected.code
    assert_equal 0, recorder.count
    assert_equal [[transmitter.issuer, PUSH, SetOutcome::INVALID]], metrics.sets
  end

  def test_failing_handler_does_not_keep_others_from_handling_and_allows_redelivery
    transmitter = TestTransmitter.new
    after = Recorder.new
    boom = HandlerFunc.new(->(_context) { raise "boom" }, name: "test.boom")
    p = processor(transmitter, boom, after)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    handling = assert_raises(HandlingError) { p.process(encoded_set, PUSH) }

    assert_equal 1, handling.failed
    assert_includes handling.message, "boom"
    assert_match(/boom\z/, handling.handler)
    assert_equal 1, after.count, "the handler after the failing one ran"
    # the redelivery runs the handlers again
    assert_raises(HandlingError) { p.process(encoded_set, PUSH) }
    assert_equal 2, after.count, "redelivered"
  end

  # Python raises an AssertionError, Go panics: here a handler raises a StandardError that is not
  # a RuntimeError. An Exception that is no StandardError (Interrupt, NoMemoryError) is not a
  # failed handler, it passes through the processor.
  def test_panicking_handler_counts_as_failed
    transmitter = TestTransmitter.new
    kaboom = ->(_context) { raise Kaboom, "kaboom" }

    handling = assert_raises(HandlingError) do
      processor(transmitter, kaboom).process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH)
    end

    # by its type: what a handler raises may quote what it called
    assert_includes handling.message, "Kaboom"
    refute_includes handling.message, "kaboom"
    assert_kind_of Kaboom, handling.cause
    assert_equal "kaboom", handling.cause.message
  end

  def test_set_being_handled_elsewhere_is_left_for_a_redelivery
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = Processor.new(verifier(transmitter), dedup_store: InProgressStore.new(10)).add_handler(recorder)

    assert_raises(InProgressError) { p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH) }
    assert_equal 0, recorder.count
  end

  def test_failing_dedup_store_is_reported_as_store_error
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = Processor.new(verifier(transmitter), dedup_store: BrokenStore.new(10)).add_handler(recorder)

    error = assert_raises(StoreError) { p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH) }

    assert_kind_of IOError, error.cause
    assert_equal 0, recorder.count
  end

  def test_rejects_set_with_critical_subject_member_the_receiver_does_not_understand
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    options = quiet(
      understood_subject_members: %w[user session],
      critical_subject_members: ->(_issuer) { %w[tenant device] }
    )
    p = Processor.new(verifier(transmitter), dedup_store: InMemoryJtiDedupStore.new(10), options: options)
                 .add_handler(recorder)
    with_tenant = Subjects.complex_members({ "user" => alice(transmitter), "tenant" => Subjects.opaque("t-1") })

    rejected = assert_raises(RejectedError) { p.process(transmitter.set("CaepSessionRevoked", with_tenant), PUSH) }

    assert_equal ErrorCode::INVALID_REQUEST, rejected.code
    assert_includes rejected.message, "tenant"
    assert_equal 0, recorder.count
    # a critical member that is absent, or one that is understood, is fine
    subject = Subjects.complex_subject(user: alice(transmitter), session: Subjects.opaque("s1"))
    result = p.process(transmitter.set("CaepSessionRevoked", subject), PUSH)

    assert_same ProcessingOutcome::HANDLED, result.outcome
    assert_equal 1, recorder.count
  end

  def test_stream_verification_check_runs_before_the_handlers
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    checked = []
    check = lambda do |event|
      state = event.event("SsfStreamVerification")
      checked << (state.nil? ? "" : state["state"].to_s)
      if !state.nil? && state["state"] != "expected"
        raise RejectedError.new(ErrorCode::INVALID_STATE, "not the state this receiver sent")
      end
    end
    lookup = ->(issuer) { issuer == transmitter.issuer ? check : nil }
    p = processor(transmitter, recorder, options: quiet(stream_verifications: lookup))
    stream = Subjects.opaque("stream-1")
    claims = transmitter.set_claims_with_payload("SsfStreamVerification", stream, { "state" => "other" })

    rejected = assert_raises(RejectedError) { p.process(transmitter.sign_set(claims), PUSH) }

    assert_equal ErrorCode::INVALID_STATE, rejected.code
    assert_equal 0, recorder.count
    claims = transmitter.set_claims_with_payload("SsfStreamVerification", stream, { "state" => "expected" })

    assert_predicate p.process(transmitter.sign_set(claims), PUSH), :handled?
    assert_equal %w[other expected], checked
    assert_equal 1, recorder.count
  end

  # what works

  def test_hands_verified_set_to_all_handlers
    transmitter = TestTransmitter.new
    first = Recorder.new
    second = Recorder.new
    p = processor(transmitter, first, second)

    result = p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH)

    assert_same ProcessingOutcome::HANDLED, result.outcome
    assert_predicate result, :handled?
    assert_equal transmitter.issuer, result.token.issuer
    assert_equal [1, 1], [first.count, second.count]
    assert_same PUSH, first.contexts[0].delivery_method
    assert_equal 2, p.handler_count
  end

  def test_skips_set_that_was_processed_before
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    metrics = RecordingMetrics.new
    p = processor(transmitter, recorder, options: quiet(metrics: metrics))
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    p.process(encoded_set, PUSH)

    result = p.process(encoded_set, :poll) # a Symbol names the delivery as well

    assert_same ProcessingOutcome::DUPLICATE, result.outcome
    assert_predicate result, :duplicate?
    assert_equal 1, recorder.count
    assert_equal [
      [transmitter.issuer, PUSH, SetOutcome::HANDLED],
      [transmitter.issuer, POLL, SetOutcome::DUPLICATE]
    ], metrics.sets
    assert_equal [[transmitter.issuer, EventTypes::CAEP_SESSION_REVOKED, PUSH]], metrics.events
  end

  def test_processes_duplicates_without_dedup_store
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    p = Processor.new(verifier(transmitter)).add_handler(recorder)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    p.process(encoded_set, PUSH)
    p.process(encoded_set, PUSH)

    assert_equal 2, recorder.count, "both handled"
  end

  # Replaces +test_sync_handler_runs_in_a_worker_thread+ of the Python port: there a sync handler
  # is moved off the event loop. Here there is no loop and no sync/async distinction; the
  # handlers run in order on the thread that calls +process+, as in the Go port.
  def test_handlers_run_in_order_on_the_calling_thread
    transmitter = TestTransmitter.new
    seen = []
    first = ->(_context) { seen << [:first, Thread.current] }
    p = processor(transmitter, first) { |_context| seen << [:block, Thread.current] }

    p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH)

    assert_equal [[:first, Thread.current], [:block, Thread.current]], seen
  end

  def test_claim_is_renewed_while_a_long_handler_runs
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    store = CountingStore.new(10, lease: 60, clock: clock)
    release = Queue.new
    slow = ->(_context) { release.pop }
    p = Processor.new(verifier(transmitter), dedup_store: store, options: quiet(claim_renewal: 0.01))
    p.add_handler(slow)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    processing = in_thread { p.process(encoded_set, PUSH) }

    eventually(what: "the claim is renewed while the handler runs") { store.renewals >= 2 }
    # the renewal keeps the claim although the lease would have passed
    clock.advance(61)
    renewed = store.renewals
    eventually { store.renewals >= renewed + 2 }

    assert_same JtiClaimState::IN_PROGRESS, store.claim(token_of(encoded_set)).state, "still held"
    release << true

    assert_predicate processing.value, :handled?
    assert_predicate p.process(encoded_set, PUSH), :duplicate?, "the success was recorded"
    # the renewal ended with the handlers
    renewed = store.renewals
    Testing.during(duration: 0.05, what: "no renewal after the handlers") { store.renewals == renewed }
  end

  def test_result_of_handlers_is_neither_recorded_nor_acknowledged_when_the_claim_was_taken_over
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    store = CountingStore.new(10, lease: 60, clock: clock)
    release = Queue.new
    started = Queue.new
    slow = lambda do |_context|
      started << true
      release.pop
    end
    metrics = RecordingMetrics.new
    options = quiet(claim_renewal: 0.01, metrics: metrics)
    p = Processor.new(verifier(transmitter), dedup_store: store, options: options)
    p.add_handler(slow)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    processing = in_thread { p.process(encoded_set, PUSH) }
    started.pop
    # another instance takes the SET over after the lease; a renewal may come in between the two
    # and keep the claim for this lease, so the take-over is tried until it succeeds
    eventually(what: "the SET is taken over") do
      clock.advance(61)
      store.claim(token_of(encoded_set)).granted?
    end
    eventually(what: "the renewal notices the take-over") { store.lost >= 1 }
    release << true

    # the handlers ran to completion here, but the SET is the other instance's to acknowledge:
    # a 202 or a poll acknowledgement from here would hide a failure there from the transmitter
    assert_raises(InProgressError) { processing.value }
    assert_equal SetOutcome::IN_PROGRESS, metrics.sets.last[2]
    # the first instance did not record the success: the claim of the second still holds
    assert_same JtiClaimState::IN_PROGRESS, store.claim(token_of(encoded_set)).state
  end

  def test_claim_lost_between_the_last_renewal_and_the_record_of_the_success_is_not_acknowledged_either
    # without renewal the lease bounds the handlers; a slow one outlives it, and processed is
    # the first to learn that the claim is gone
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    store = InMemoryJtiDedupStore.new(10, lease: 60, clock: clock)
    release = Queue.new
    started = Queue.new
    slow = lambda do |_context|
      started << true
      release.pop
    end
    p = Processor.new(verifier(transmitter), dedup_store: store, options: quiet)
    p.add_handler(slow)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    processing = in_thread { p.process(encoded_set, PUSH) }
    started.pop
    clock.advance(61)
    taken_over = store.claim(token_of(encoded_set))

    assert_predicate taken_over, :granted?
    release << true

    assert_raises(InProgressError) { processing.value }
    assert_same JtiClaimState::IN_PROGRESS, store.claim(token_of(encoded_set)).state
  end

  def test_store_that_does_not_say_it_recorded_the_success_does_not_acknowledge
    # fail closed: a store written against the earlier protocol returns nil from processed
    transmitter = TestTransmitter.new
    p = Processor.new(verifier(transmitter), dedup_store: SilentStore.new(10), options: quiet)
    p.add_handler(->(_context) {})

    assert_raises(InProgressError) { p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), PUSH) }
  end

  def test_set_taken_over_by_a_second_instance_is_acknowledged_by_that_instance_only
    # two processors over one store: the first holds the SET past the lease, the second takes it
    # over and completes; the first, when its handler returns, leaves the SET to the second
    transmitter = TestTransmitter.new
    clock = ManualClock.new
    store = InMemoryJtiDedupStore.new(10, lease: 60, clock: clock)
    release = Queue.new
    started = Queue.new
    handled = Queue.new
    slow = lambda do |_context|
      handled << "first"
      started << true
      release.pop
    end
    quick = ->(_context) { handled << "second" }
    first = Processor.new(verifier(transmitter), dedup_store: store, options: quiet(claim_renewal: 0.01))
    first.add_handler(slow)
    second = Processor.new(verifier(transmitter), dedup_store: store, options: quiet)
    second.add_handler(quick)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    processing = in_thread { first.process(encoded_set, PUSH) }
    started.pop

    assert_raises(InProgressError) { second.process(encoded_set, PUSH) } # within the lease: the first holds it
    # after the lease: taken over and completed. The renewal thread of the first runs in parallel
    # and may renew the claim between the advance of the clock and the take-over, which is then
    # tried again (in the Python test nothing runs between the two)
    result = nil
    eventually(what: "the second instance takes the SET over") do
      clock.advance(61)
      result = second.process(encoded_set, PUSH)
    rescue InProgressError
      false
    end

    assert_predicate result, :handled?
    release << true

    assert_raises(InProgressError) { processing.value }
    assert_equal 2, handled.size
    # the redelivery the first asked for finds the SET processed: handled once more by nobody
    assert_same ProcessingOutcome::DUPLICATE, second.process(encoded_set, PUSH).outcome
    assert_equal %w[first second], Array.new(handled.size) { handled.pop }
  end

  # Not in the Python suite: the renewal thread belongs to the call and ends with it, also when
  # a handler fails, and a store whose renewal fails is tried again and does not fail the SET.
  def test_renewal_ends_with_the_handlers_and_survives_a_failing_store
    transmitter = TestTransmitter.new
    failing = Class.new(CountingStore) do
      def renew(token, claim)
        super
        raise IOError, "database down"
      end
    end
    store = failing.new(10)
    release = Queue.new
    options = quiet(claim_renewal: 0.005)
    p = Processor.new(verifier(transmitter), dedup_store: store, options: options)
    p.add_handler(->(_context) { release.pop })
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    processing = in_thread { p.process(encoded_set, PUSH) }

    eventually(what: "a failed renewal is tried again") { store.renewals >= 2 }
    release << true

    assert_predicate processing.value, :handled?
    assert_empty(Thread.list.select { |thread| thread.name == "easyssf-claim-renewal" })
  end

  def test_issuer_of_a_rejected_set_is_only_reported_if_it_is_a_transmitter_of_the_receiver
    transmitter = TestTransmitter.new
    metrics = RecordingMetrics.new
    p = Processor.new(verifier(transmitter), options: quiet(metrics: metrics))
    # rejected, of the transmitter: its issuer
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://another-receiver.example"
    rejected = assert_raises(RejectedError) { p.process(transmitter.sign_set(claims), PUSH) }

    assert_equal ErrorCode::INVALID_AUDIENCE, rejected.code
    # rejected, with an issuer anyone can make up: no transmitter
    claims["iss"] = "https://made-up.example/#{EasySsf.new_jti}"
    rejected = assert_raises(RejectedError) { p.process(transmitter.sign_set(claims), PUSH) }

    assert_equal ErrorCode::INVALID_ISSUER, rejected.code
    assert_raises(RejectedError) { p.process("garbage", PUSH) }
    # no transmitter is nil here, "" in the Python port
    assert_equal [transmitter.issuer, nil, nil], metrics.sets.map(&:first)
  end

  def test_verifier_that_does_not_know_its_issuers_counts_rejected_sets_for_no_transmitter
    transmitter = TestTransmitter.new
    metrics = RecordingMetrics.new
    inner = verifier(transmitter)
    wrapping = Object.new
    wrapping.define_singleton_method(:verify) { |encoded_set| inner.verify(encoded_set) }
    p = Processor.new(wrapping, options: quiet(metrics: metrics))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://another-receiver.example"

    assert_raises(RejectedError) { p.process(transmitter.sign_set(claims), PUSH) }
    assert_nil metrics.sets[0][0]
  end

  def test_handlers_are_told_the_issuers_the_transmitter_is_responsible_for
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    idp = "https://idp.example"
    p = processor(transmitter, recorder, options: quiet(subject_issuers: ->(_issuer) { [idp] }))
    p.process(transmitter.set("CaepSessionRevoked", alice(transmitter)), POLL)

    assert_equal [transmitter.issuer, idp], recorder.contexts[0].subject_issuers
    assert_same POLL, recorder.contexts[0].delivery_method
  end

  # Ruby only: a verified SET cannot be changed, so a handler neither changes what the next
  # handler sees nor the jti the success is recorded under.
  def test_handler_cannot_change_the_set_the_next_handler_and_the_dedup_store_see
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    changing = lambda do |context|
      context.event_token.jti.upcase!
      context.event(EventTypes::CAEP_SESSION_REVOKED)["reason"] = "changed"
    end
    store = InMemoryJtiDedupStore.new(10)
    p = Processor.new(verifier(transmitter), dedup_store: store, options: quiet).add_handler(changing, recorder)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    failed = assert_raises(HandlingError) { p.process(encoded_set, PUSH) }

    assert_kind_of FrozenError, failed.cause
    assert_equal token_of(encoded_set).jti, recorder.contexts[0].event_token.jti, "the next handler sees the SET"
    assert_equal 0, store.size, "the claim was forgotten under the jti it was made with"
  end
end
