# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# Publishing and delivery through the outbox: push (RFC 8935), poll (RFC 8936), the status of a
# stream (SSF 1.0, section 8.1.2) and what is hard to get right about them.
# +tests/test_delivery.py+ of the Python port; registrations, metrics and tracing have test files
# of their own.
class TransmitterDeliveryTest < Minitest::Test
  include TransmitterSupport
  include EasySsf::Testing::Waiting

  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", { "reason_admin" => { "en" => "Logged out" } })
  CREDENTIAL_CHANGE = EasySsf::Caep::Event.of("CaepCredentialChange", { "change_type" => "update" })

  def setup
    @fixture = new_fixture
  end

  attr_reader :fixture

  def transmitter
    fixture.transmitter
  end

  def publish(event = SESSION_REVOKED, subject = ALICE, **)
    transmitter.publish(event, subject, **)
  end

  # The jti of the one SET a publication queued.
  def published(event = SESSION_REVOKED, subject = ALICE, **)
    publish(event, subject, **).queued.fetch(0)[1]
  end

  def entry(stream_id, jti, **)
    OutboxEntry.new(issuer: ISSUER, stream_id: stream_id, jti: jti, encoded_set: "e30.e30.sig",
                    queued_at: fixture.clock.call, **)
  end

  def disable_and_enable(stream_id)
    fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "disabled" })
    fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "enabled" })
  end

  # what must not be delivered

  def test_event_of_a_type_or_a_subject_the_stream_does_not_get_is_not_queued
    stream_id = fixture.poll_stream(["CaepSessionRevoked"])

    assert_empty publish(CREDENTIAL_CHANGE).queued
    # an event type of the application that the transmitter does not support
    assert_empty publish(GenericEvent.new("https://events.example/thing")).queued
    # a subject the receiver removed (default_subjects ALL)
    # SSF 1.0, section 8.1.3.3: 204 for a subject that was removed
    fixture.json("POST", "/subjects/remove", { "stream_id" => stream_id, "subject" => ALICE }, status: 204)

    assert_empty publish.queued
    assert_empty publish(SESSION_REVOKED, Subjects.complex_subject(user: ALICE, session: Subjects.opaque("s1"))).queued
    assert_equal 1, publish(SESSION_REVOKED, Subjects.email("bob@example.com")).queued.length
  end

  def test_stream_gets_the_events_of_the_subjects_its_receiver_added_where_none_is_the_default
    @fixture = new_fixture(default_subjects: "NONE")
    stream_id = fixture.poll_stream

    assert_empty publish.queued
    fixture.json("POST", "/subjects/add", { "stream_id" => stream_id, "subject" => ALICE, "verified" => true })

    assert_equal 1, publish.queued.length
    # a member of a complex subject counts
    complex = Subjects.complex_subject(user: ALICE, session: Subjects.opaque("s1"))

    assert_equal 1, publish(SESSION_REVOKED, complex).queued.length
    assert_empty publish(SESSION_REVOKED, Subjects.email("bob@example.com")).queued
    fixture.json("POST", "/subjects/remove", { "stream_id" => stream_id, "subject" => ALICE }, status: 204)

    assert_empty publish.queued
  end

  def test_disabled_stream_drops_what_waits_and_what_comes
    # SSF 1.0, section 8.1.2
    stream_id = fixture.poll_stream
    publish
    fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "disabled" })

    assert_empty fixture.statuses(stream_id)
    assert_empty publish.queued
    # a verification request for a disabled stream does nothing
    assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => "s" }).status
    assert_equal({ "sets" => {}, "moreAvailable" => false }, fixture.poll(stream_id))
  end

  def test_paused_stream_holds_its_events_and_delivers_them_when_it_is_enabled_again
    stream_id = fixture.poll_stream
    publish
    fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "paused" })
    publish(CREDENTIAL_CHANGE)
    fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => "s" })

    assert_equal [EntryStatus::HELD] * 3, fixture.statuses(stream_id)
    assert_empty fixture.poll(stream_id)["sets"]
    fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "enabled" })
    sets = fixture.poll(stream_id)["sets"]

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE,
                  EventTypes::SSF_STREAM_VERIFICATION], types_of(sets)
    # SSF 1.0, section 4.1.9: every SET has a txn, the verification event as well
    assert_empty(sets.values.select { |encoded| token_of(encoded).txn.nil? })
  end

  def test_set_queued_before_a_stream_was_disabled_is_not_delivered_after_it_is_enabled_again
    # a publisher that read the stream before it was disabled queues its SET afterwards: the SET
    # carries the generation of the stream it read, and is dropped at the push
    stream_id = fixture.push_stream

    assert_equal 0, transmitter.stream_store.find(ISSUER, stream_id).generation
    disable_and_enable(stream_id)

    assert_equal 1, transmitter.stream_store.find(ISSUER, stream_id).generation
    assert transmitter.outbox.add(entry(stream_id, "late", push: true, generation: 0))
    fresh = published

    assert_equal 1, transmitter.drain
    assert_equal([fresh], fixture.pusher.pushed.map { |_, _, pushed| jti_of(pushed) })
    assert_nil transmitter.outbox.find(ISSUER, stream_id, "late"), "dropped, not kept for later"
  end

  def test_poll_drops_sets_of_an_earlier_generation_and_reads_again_for_the_places_they_took
    stream_id = fixture.poll_stream
    disable_and_enable(stream_id)
    3.times { |index| transmitter.outbox.add(entry(stream_id, "late-#{index}", push: false, generation: 0)) }
    fresh = Array.new(3) { published }
    # the first read finds the two late SETs: the answer is built from a read without them
    answer = fixture.poll(stream_id, { "maxEvents" => 2 })

    assert_equal fresh.first(2), answer["sets"].keys
    assert answer["moreAvailable"]
    assert_equal fresh, transmitter.outbox.of_stream(ISSUER, stream_id).map(&:jti)
    answer = fixture.poll(stream_id, { "maxEvents" => 2, "ack" => fresh.first(2) })

    assert_equal fresh.last(1), answer["sets"].keys
    refute answer["moreAvailable"]
  end

  def test_poll_that_keeps_finding_sets_of_an_earlier_generation_gives_up_reading_after_a_few_times
    stream_id = fixture.poll_stream
    disable_and_enable(stream_id)
    10.times do |index|
      transmitter.outbox.add(entry(stream_id, format("late-%02d", index), push: false, generation: 0))
    end
    fresh = published
    # three reads of two places each drop six, four late SETs are left before the fresh one: the
    # answer carries none of them, and says that there is more
    assert_equal({ "sets" => {}, "moreAvailable" => true }, fixture.poll(stream_id, { "maxEvents" => 2 }))
    waiting = transmitter.outbox.of_stream(ISSUER, stream_id).map(&:jti)

    assert_equal 5, waiting.length
    assert_equal fresh, waiting.last
    # the next poll drops the four that are left and hands out what is not late
    assert_equal [fresh], fixture.poll(stream_id, { "maxEvents" => 2 })["sets"].keys
    assert_equal [fresh], transmitter.outbox.of_stream(ISSUER, stream_id).map(&:jti)
  end

  def test_set_the_receiver_reports_an_error_for_is_not_sent_again
    stream_id = fixture.poll_stream
    refused = published
    accepted = published(CREDENTIAL_CHANGE)

    assert_equal [refused, accepted], fixture.poll(stream_id)["sets"].keys
    # neither acknowledged nor reported: handed out again (RFC 8936, section 2.4)
    assert_equal [refused, accepted], fixture.poll(stream_id)["sets"].keys
    errors = { refused => { "err" => "invalid_audience", "description" => "not for me" } }

    assert_empty fixture.poll(stream_id, { "ack" => [accepted], "setErrs" => errors })["sets"]
    given_up = transmitter.outbox.find(ISSUER, stream_id, refused)

    assert_same EntryStatus::DEAD_LETTER, given_up.status
    assert_same DeadLetterCause::RECEIVER_ERROR, given_up.cause
    # the code, which is known, and nothing of the description, which is text of the receiver
    assert_equal "the receiver reported invalid_audience", given_up.last_error
    assert_same EntryStatus::DELIVERED, transmitter.outbox.find(ISSUER, stream_id, accepted).status
  end

  def test_set_the_receiver_refuses_with_400_is_given_up_and_not_pushed_again
    stream_id = fixture.push_stream
    jti = published
    fixture.pusher.answer(PushOutcome::REFUSED, error: "400 invalid_key")

    assert_equal 0, transmitter.drain
    entry = transmitter.outbox.find(ISSUER, stream_id, jti)

    assert_same EntryStatus::DEAD_LETTER, entry.status
    assert_same DeadLetterCause::HANDLER, entry.cause
    assert_includes entry.last_error, "invalid_key"
    fixture.clock.advance(24 * 3600)

    assert_equal 0, transmitter.drain
    assert_equal 1, fixture.pusher.pushed.length
  end

  def test_set_is_not_pushed_to_an_endpoint_that_is_no_longer_allowed
    # the policy is asked again right before every push
    allowed = true
    policy = ->(_url, _receiver) { allowed ? nil : "the host is not one of this receiver" }
    transmitter = Transmitter.new(Settings.new(ISSUER, events_supported: ["CaepSessionRevoked"]), signer,
                                  pusher: fixture.pusher, push_endpoint_policy: policy, logger: quiet)
    delivery = { "method" => PUSH_URI, "endpoint_url" => PUSH_URL }
    stream_id = transmitter.create_stream("receiver", { "delivery" => delivery }).stream_id
    jti = transmitter.publish(SESSION_REVOKED, ALICE).queued[0][1]
    allowed = false

    assert_equal 0, transmitter.drain
    assert_empty fixture.pusher.pushed
    entry = transmitter.outbox.find(ISSUER, stream_id, jti)

    assert_same EntryStatus::DEAD_LETTER, entry.status
    assert_includes entry.last_error, "the push endpoint is not allowed"
  end

  # push delivery

  def test_published_event_is_signed_as_a_set_and_pushed_with_the_header_of_the_receiver
    stream_id = fixture.push_stream(header: "Bearer push-secret")
    publication = publish(txn: "txn-1")

    assert_equal "txn-1", publication.txn
    assert_equal [stream_id], publication.queued.map(&:first)
    assert_equal 1, transmitter.drain
    assert_equal 1, fixture.pusher.pushed.length
    url, header, encoded_set = fixture.pusher.pushed.first

    assert_equal [PUSH_URL, "Bearer push-secret"], [url, header]
    protected_header = JSON.parse(encoded_set.split(".").first.tr("-_", "+/").unpack1("m"))

    assert_equal [Signing::SECEVENT_JWT_TYPE, EasySsf::Testing.shared_key.key_id],
                 protected_header.values_at("typ", "kid")
    token = token_of(encoded_set)

    assert_equal [ISSUER, ["receiver"], "txn-1"], [token.issuer, token.audience, token.txn]
    assert_equal ALICE, token.subject_id
    assert_equal({ EventTypes::CAEP_SESSION_REVOKED => { "reason_admin" => { "en" => "Logged out" } } }, token.events)
    assert_equal [EntryStatus::DELIVERED], fixture.statuses(stream_id)
    assert_equal 0, transmitter.drain
    assert_equal 1, fixture.pusher.pushed.length, "pushed once"
  end

  def test_failed_push_is_tried_again_with_a_backoff_and_given_up_after_the_last_attempt
    stream_id = fixture.push_stream
    jti = published
    waits = [1, 5, 30, 120, 600, 3600, 21_600, 86_400]
    # an attempt more than there are delays, or the last delay is never waited: about 31 hours
    assert_equal waits.length + 1, OutboxSettings.new.max_attempts
    assert_includes (31 * 3600)..(32 * 3600), waits.sum
    waits.each_with_index do |wait, index|
      attempt = index + 1
      fixture.pusher.answer(PushOutcome::FAILED, error: "503 down")

      assert_equal 0, transmitter.drain
      entry = transmitter.outbox.find(ISSUER, stream_id, jti)

      assert_equal [EntryStatus::PENDING, attempt], [entry.status, entry.attempts]
      # not before its backoff is over
      fixture.clock.advance(wait - 1)
      transmitter.drain

      assert_equal attempt, fixture.pusher.pushed.length, "pushed again before #{wait} s were over"
      fixture.clock.advance(1)
    end
    fixture.pusher.answer(PushOutcome::FAILED, error: "503 still down")
    transmitter.drain
    entry = transmitter.outbox.find(ISSUER, stream_id, jti)

    assert_equal [EntryStatus::DEAD_LETTER, 9], [entry.status, entry.attempts]
    assert_equal [DeadLetterCause::ATTEMPTS_EXHAUSTED, "503 still down"], [entry.cause, entry.last_error]
  end

  def test_receiver_that_asks_to_wait_is_waited_for_and_no_attempt_is_counted
    stream_id = fixture.push_stream
    first = published
    second = published(CREDENTIAL_CHANGE)
    fixture.pusher.answer(PushOutcome::RETRY_AFTER, retry_after: 30)

    assert_equal 0, transmitter.drain
    # after a failure the other SETs of that stream are left for the next tick
    assert_equal 1, fixture.pusher.pushed.length
    entry = transmitter.outbox.find(ISSUER, stream_id, first)

    assert_equal [0, EntryStatus::PENDING], [entry.attempts, entry.status]
    fixture.clock.advance(31)

    assert_equal 2, transmitter.drain
    assert_equal([first, first, second], fixture.pusher.pushed.map { |_, _, pushed| jti_of(pushed) })
  end

  def test_sets_of_a_stream_that_is_gone_or_no_longer_pushed_to_are_given_up_or_delivered_the_new_way
    stream_id = fixture.push_stream
    jti = published
    # the receiver changes the delivery: what waits is fetched now
    fixture.json("PATCH", "/streams", { "stream_id" => stream_id, "delivery" => { "method" => POLL_URI } })

    assert_equal 0, transmitter.drain
    assert_empty fixture.pusher.pushed
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
    # a stream that is deleted takes what waits with it
    assert_equal 204, fixture.call("DELETE", "/streams?stream_id=#{stream_id}").status
    assert_empty transmitter.outbox.of_stream(ISSUER, stream_id)
  end

  def test_delivered_and_given_up_entries_are_kept_for_a_while_and_then_removed
    stream_id = fixture.poll_stream
    delivered = published
    fixture.poll(stream_id, { "maxEvents" => 0, "ack" => [delivered] })
    never_fetched = published(CREDENTIAL_CHANGE)
    fixture.clock.advance(61 * 60)
    transmitter.drain

    assert_equal [never_fetched], transmitter.outbox.of_stream(ISSUER, stream_id).map(&:jti)
    # a SET nobody fetched is given up after a week, and removed a week after that
    fixture.clock.advance(7 * 24 * 3600)
    transmitter.drain

    assert_same DeadLetterCause::PENDING_MAX_AGE, transmitter.outbox.find(ISSUER, stream_id, never_fetched).cause
    fixture.clock.advance((7 * 24 * 3600) + 1)
    transmitter.drain

    assert_empty transmitter.outbox.of_stream(ISSUER, stream_id)
  end

  # publishing

  def test_event_published_under_an_idempotency_key_is_the_same_set_however_often_it_is_published
    stream_id = fixture.poll_stream
    first = publish(idempotency_key: "logout-s1")
    again = publish(idempotency_key: "logout-s1")

    assert_equal 1, first.queued.length
    assert_empty again.queued
    assert_equal [stream_id], again.duplicates
    jti = first.queued[0][1]

    assert_equal 64, jti.length
    refute_includes jti, "logout", "the jti tells nothing of the key"
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
    # also after it was delivered, for as long as the entry is kept
    fixture.poll(stream_id, { "maxEvents" => 0, "ack" => [jti] })

    assert_empty publish(idempotency_key: "logout-s1").queued
    # another event type, another key and no key are other SETs
    refute_equal jti, published(CREDENTIAL_CHANGE, idempotency_key: "logout-s1")
    refute_equal jti, published(idempotency_key: "logout-s2")
    refute_equal jti, published
  end

  def test_sets_of_one_occurrence_carry_one_transaction_id_and_each_publication_has_one
    stream_id = fixture.poll_stream
    one = publish
    other = publish(CREDENTIAL_CHANGE, txn: one.txn)
    apart = publish

    refute_nil one.txn
    assert_equal one.txn, other.txn
    refute_equal one.txn, apart.txn
    sets = fixture.poll(stream_id)["sets"]

    assert_equal([one.txn, one.txn, apart.txn], sets.values.map { |encoded| token_of(encoded).txn })
  end

  def test_subject_that_is_no_identifier_and_an_event_that_makes_too_large_a_set_are_refused
    fixture.poll_stream
    assert_raises(ArgumentError) { publish(SESSION_REVOKED, {}) }
    assert_raises(ArgumentError) { publish(SESSION_REVOKED, "alice") }
    large = Caep::Event.of("CaepSessionRevoked", { "reason_admin" => { "en" => "x" * 70_000 } })
    refused = assert_raises(ArgumentError) { publish(large) }

    assert_includes refused.message, "max_set_size"
  end

  # Takes what is to be done after the commit, as a transaction of the application would.
  def transactional(**)
    @after_commit = []
    Transmitter.new(fixture.transmitter.settings, signer, pusher: fixture.pusher, logger: quiet,
                                                          after_commit: @after_commit.method(:<<), **)
  end

  def test_set_published_in_a_transaction_is_queued_with_it_and_pushed_after_the_commit
    transmitter = transactional(clock: fixture.clock, outbox_settings: OutboxSettings.new(interval: 0.01))
    delivery = { "method" => PUSH_URI, "endpoint_url" => PUSH_URL }
    stream_id = transmitter.create_stream("receiver", { "delivery" => delivery }).stream_id
    transmitter.start
    begin
      jti = transmitter.publish(SESSION_REVOKED, ALICE).queued[0][1]
      # queued with the transaction, and not pushed before its commit, also not by a tick
      assert_same EntryStatus::PENDING, transmitter.outbox.find(ISSUER, stream_id, jti).status
      during(duration: 0.05, what: "no push before the commit") { fixture.pusher.pushed.empty? }

      assert_equal 0, transmitter.drain
      assert_empty fixture.pusher.pushed, "pushed before the commit"
      # the commit: the push fails, and is picked up by a later tick rather than lost
      fixture.pusher.answer(PushOutcome::FAILED, error: "connection reset")
      @after_commit.each(&:call)
      eventually(what: "the push after the commit") { fixture.pusher.pushed.length == 1 }
      eventually(what: "the failed push is recorded") do
        transmitter.outbox.find(ISSUER, stream_id, jti).attempts == 1
      end

      assert_same EntryStatus::PENDING, transmitter.outbox.find(ISSUER, stream_id, jti).status
      fixture.clock.advance(2)
      eventually(what: "the next attempt") { fixture.pusher.pushed.length == 2 }

      assert_equal jti, jti_of(fixture.pusher.pushed.last[2])
      eventually(what: "the delivery is recorded") do
        transmitter.outbox.find(ISSUER, stream_id, jti).status.equal?(EntryStatus::DELIVERED)
      end
    ensure
      transmitter.stop
    end

    refute_predicate transmitter, :running?
  end

  def test_set_of_a_transaction_that_has_not_committed_is_not_handed_out_to_a_poll
    transmitter = transactional
    stream_id = transmitter.create_stream("receiver", {}).stream_id
    jti = transmitter.publish(SESSION_REVOKED, ALICE).queued[0][1]

    assert_equal({ "sets" => {}, "moreAvailable" => false }, transmitter.poll("receiver", stream_id, {}))
    @after_commit[0].call

    assert_equal [jti], transmitter.poll("receiver", stream_id, {})["sets"].keys
  end

  def test_application_sets_the_status_and_the_receiver_is_told_with_a_stream_updated_event
    # SSF 1.0, section 8.1.5: the event is about the stream itself and goes out whatever the status
    stream_id = fixture.poll_stream
    publish
    status = transmitter.set_status(stream_id, StreamState::PAUSED, reason: "maintenance")

    assert_predicate status, :paused?
    assert_equal "maintenance", status.reason
    sets = fixture.poll(stream_id)["sets"]
    updated = sets.values.map { |encoded| StreamEvent.in_token(token_of(encoded)).first }

    assert_equal 1, updated.length
    assert_predicate updated.first, :updated?
    assert_equal %w[paused maintenance], [updated.first.status, updated.first.reason]
    assert_equal({ "format" => "opaque", "id" => stream_id }, token_of(sets.values.first).subject_id)
    fixture.poll(stream_id, { "maxEvents" => 0, "ack" => sets.keys })
    # disabled: what waits is dropped, the event about the status still goes out
    transmitter.set_status(stream_id, :disabled)

    assert_equal [EventTypes::SSF_STREAM_UPDATED], types_of(fixture.poll(stream_id)["sets"])
    # the status it has already: left as it is, and no event
    transmitter.set_status(stream_id, StreamState::DISABLED)

    assert_equal 1, fixture.poll(stream_id)["sets"].length
    assert_raises(KeyError) { transmitter.set_status("no-such-stream", StreamState::PAUSED) }
  end

  def test_transmitter_that_starts_puts_right_what_waits_for_its_streams
    stream_id = fixture.poll_stream
    transmitter.outbox.add(entry(stream_id, "held", push: false, status: EntryStatus::HELD))
    transmitter.outbox.add(entry("gone", "orphan", push: true))
    transmitter.reconcile_streams

    # held though the stream is enabled: due again
    assert_equal [EntryStatus::PENDING], fixture.statuses(stream_id)
    assert_same DeadLetterCause::ORPHANED, transmitter.outbox.find(ISSUER, "gone", "orphan").cause
  end

  # A pusher that fails with a message that quotes what it called.
  class Throwing
    def push(endpoint_url, authorization_header, _encoded_set)
      raise "could not push to #{endpoint_url}?token=s3cr3t with #{authorization_header}"
    end
  end

  def test_pusher_that_throws_is_a_push_that_failed_and_named_by_its_type
    stream_id = fixture.push_stream
    jti = published
    transmitter.instance_variable_set(:@pusher, Throwing.new)

    assert_equal 0, transmitter.drain
    entry = transmitter.outbox.find(ISSUER, stream_id, jti)
    # tried again like any failed push, and nothing of the message is kept
    assert_equal [EntryStatus::PENDING, 1], [entry.status, entry.attempts]
    assert_equal "RuntimeError", entry.last_error
  end

  # a stream that is polled by the time a SET for it is pushed

  # An outbox that lets a test do something right before an entry is added.
  class OutboxWithAHook < EasySsf::Transmitting::InMemoryOutbox
    attr_accessor :before_add

    def add(entry)
      hook = @before_add
      @before_add = nil
      hook&.call
      super
    end
  end

  def test_set_queued_for_a_stream_that_is_polled_by_the_time_it_is_pushed_goes_to_the_poll
    # A SET is published for a stream that is pushed to, and before it is in the outbox the
    # receiver has its stream polled. The change does not see the SET, and the drainer comes to
    # it. The SET is one of the stream all the same: it is to be had with a poll, not given up.
    outbox = OutboxWithAHook.new
    @fixture = new_fixture(transmitter: { outbox: outbox })
    stream_id = fixture.push_stream
    # before the SET is there: what changes the stream does not see it
    outbox.before_add = lambda do
      fixture.json("PATCH", "/streams", { "stream_id" => stream_id, "delivery" => { "method" => POLL_URI } })
    end
    jti = published

    assert outbox.find(ISSUER, stream_id, jti).push
    transmitter.drain

    assert_empty fixture.pusher.pushed
    assert_empty outbox.all(ISSUER, EntryStatus::DEAD_LETTER)
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
  end

  # The stream as a polled one, without what waits for it being moved.
  def make_polled(stream_id)
    stream = transmitter.stream_store.find(ISSUER, stream_id)
    request = StreamRequest.as_sent(delivery: StreamDelivery.poll, events_requested: stream.request.events_requested)
    transmitter.stream_store.save(stream.with(request: request))
  end

  def test_set_of_a_stream_that_is_polled_now_is_put_off_while_the_streams_are_changed
    stream_id = fixture.push_stream
    fixture.pusher.answer(PushOutcome::FAILED)
    jti = published
    transmitter.drain

    assert_equal 1, fixture.pusher.pushed.length
    make_polled(stream_id)
    lock = transmitter.instance_variable_get(:@lock)
    name = Transmitting.streams_lock_name(ISSUER)

    assert lock.try_acquire(name, "another node", 30)
    begin
      fixture.clock.advance(60)
      transmitter.drain
      # somebody changes a stream: the SET is neither pushed nor given up, and looked at again
      entry = transmitter.outbox.find(ISSUER, stream_id, jti)

      assert entry.push
      assert_same EntryStatus::PENDING, entry.status
      assert_equal fixture.clock.call + 5, entry.next_attempt_at
      assert_equal 1, entry.attempts
      # not looked at before its time
      fixture.clock.advance(4)
      transmitter.drain

      assert_equal entry, transmitter.outbox.find(ISSUER, stream_id, jti)
    ensure
      # the lock of a process is one for all its transmitters, the ones of the next test included
      lock.release(name, "another node")
    end
    fixture.clock.advance(1)
    transmitter.drain

    assert_equal 1, fixture.pusher.pushed.length
    moved = transmitter.outbox.find(ISSUER, stream_id, jti)

    refute moved.push
    assert_nil moved.next_attempt_at
    assert_empty transmitter.outbox.all(ISSUER, EntryStatus::DEAD_LETTER)
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
    # the lock is given back
    assert lock.try_acquire(name, "another node", 30)
    lock.release(name, "another node")
  end

  def test_set_whose_push_fails_after_its_stream_became_polled_is_handed_over_and_not_tried_again
    stream_id = fixture.push_stream
    jti = published
    # the stream becomes a polled one while the push is under way, which then fails
    pusher = fixture.pusher
    pusher.define_singleton_method(:push) do |*arguments|
      make_polled.call
      super(*arguments)
    end
    test = self
    pusher.define_singleton_method(:make_polled) { -> { test.make_polled(stream_id) } }
    pusher.answer(PushOutcome::FAILED, error: "503")
    transmitter.drain

    assert_equal 1, pusher.pushed.length
    entry = transmitter.outbox.find(ISSUER, stream_id, jti)

    refute entry.push, "the SET waits to be fetched"
    assert_equal 0, entry.attempts, "no attempt is counted for a stream that is polled"
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
  end

  def test_set_the_receiver_refused_is_given_up_also_where_its_stream_became_polled
    stream_id = fixture.push_stream
    jti = published
    pusher = fixture.pusher
    test = self
    pusher.define_singleton_method(:push) do |*arguments|
      test.make_polled(stream_id)
      super(*arguments)
    end
    pusher.answer(PushOutcome::REFUSED, error: "400 invalid_request")
    transmitter.drain

    # the receiver has seen it
    assert_same DeadLetterCause::HANDLER, transmitter.outbox.find(ISSUER, stream_id, jti).cause
    assert_empty fixture.poll(stream_id)["sets"]
  end

  def test_entry_is_claimed_only_while_it_is_delivered_the_way_it_was_read
    stream_id = fixture.push_stream
    jti = published
    outbox = transmitter.outbox
    read = outbox.find(ISSUER, stream_id, jti)
    now = fixture.clock.call
    # the stream is polled by now and what waits went with it
    assert_equal 1, outbox.change_delivery(ISSUER, stream_id, false, now)
    refute outbox.claim(read, "a drainer", now + 300, now), "a drainer would hold a SET that is to be fetched"
    assert outbox.claim(outbox.find(ISSUER, stream_id, jti), "a drainer", now + 300, now)
    # what is claimed stays as it is for a change of the stream, and is moved with held
    assert_equal 0, outbox.change_delivery(ISSUER, stream_id, true, now)
    assert_equal 1, outbox.change_delivery(ISSUER, stream_id, true, now, held: true)
    assert outbox.claim(outbox.find(ISSUER, stream_id, jti), "another drainer", now + 300, now), "nobody's afterwards"
  end

  def test_entry_a_node_holds_is_handed_over_and_is_not_that_nodes_any_more
    outbox = transmitter.outbox
    now = fixture.clock.call
    lease = now + 300
    held = entry("s1", "a1", push: true)
    outbox.add(held)

    assert outbox.claim(held, "node-1", lease, now)
    assert_equal 1, outbox.change_delivery(ISSUER, "s1", false, now, held: true)
    moved = outbox.find(ISSUER, "s1", "a1")

    refute moved.push
    assert_same EntryStatus::PENDING, moved.status
    assert_empty outbox.due(ISSUER, lease)
    assert_equal 0, outbox.change_delivery(ISSUER, "s1", false, now, held: true)
    # no node's: had it stayed pushed, another node could have it at once
    assert_equal 1, outbox.change_delivery(ISSUER, "s1", true, now)
    assert outbox.claim(held, "node-2", lease, now)
  end

  def test_entry_a_node_holds_keeps_its_way_of_delivery_when_its_stream_changes_until_the_claim_has_run_out
    outbox = transmitter.outbox
    now = fixture.clock.call
    lease = now + 300
    [entry("s1", "a1", push: true), entry("s1", "a2", push: true), entry("s1", "other", push: false),
     entry("s2", "of-another-stream", push: true)].each { |queued| outbox.add(queued) }

    assert outbox.claim(entry("s1", "a1", push: true), "node-1", lease, now)
    # a push may be under way for what a node holds: it stays as it is, and that node's
    assert_equal 1, outbox.change_delivery(ISSUER, "s1", false, now)
    assert_equal({ "a1" => true, "a2" => false, "other" => false },
                 outbox.of_stream(ISSUER, "s1").to_h { |found| [found.jti, found.push] })
    refute outbox.claim(entry("s1", "a1", push: true), "node-2", lease, now)
    assert_equal 0, outbox.change_delivery(ISSUER, "s1", false, now)
    # the node is gone, its claim run out: the entry goes with the others
    assert_equal 1, outbox.change_delivery(ISSUER, "s1", false, lease)
    assert_equal [false, false, false], outbox.of_stream(ISSUER, "s1").map(&:push)
    # and the other way round, which makes them due
    assert_equal 3, outbox.change_delivery(ISSUER, "s1", true, lease)
    assert_equal %w[a1 a2 other of-another-stream], outbox.due(ISSUER, lease).map(&:jti)
    # what is settled stays what it was
    outbox.save(outbox.find(ISSUER, "s1", "a2").with(status: EntryStatus::DELIVERED, settled_at: now))

    assert_equal 2, outbox.change_delivery(ISSUER, "s1", false, lease)
    assert outbox.find(ISSUER, "s1", "a2").push
  end

  def test_failed_push_of_a_stream_that_cannot_be_read_afterwards_costs_no_attempt
    # After a push that failed the drainer looks at the stream once more, as it may be polled
    # by now. If the stream cannot be read, the attempt is not counted: it might be the last one
    # of a SET that is to be fetched.
    stream_id = fixture.push_stream
    streams = transmitter.stream_store
    away = []
    streams.define_singleton_method(:find) do |issuer, id|
      raise "postgresql://db.internal/streams is away" unless away.empty?

      super(issuer, id)
    end
    fixture.pusher.define_singleton_method(:push) do |*arguments|
      away << true
      super(*arguments)
    end
    fixture.pusher.answer(PushOutcome::FAILED)
    jti = published
    transmitter.drain
    away.clear
    fixture.pusher.singleton_class.send(:remove_method, :push)
    found = transmitter.outbox.find(ISSUER, stream_id, jti)

    assert found.push
    assert_same EntryStatus::PENDING, found.status
    assert_equal [0, fixture.clock.call + 5], [found.attempts, found.next_attempt_at]
    assert_equal "the push failed and the stream could not be read: RuntimeError", found.last_error
    # the store is back: pushed again
    fixture.clock.advance(5)
    transmitter.drain

    assert_same EntryStatus::DELIVERED, transmitter.outbox.find(ISSUER, stream_id, jti).status
  end

  def test_hand_over_that_fails_costs_no_attempt
    # The hand-over may fail, a store that is away for a moment. That is no attempt to push: the
    # SET would be given up without ever having been pushed to where its stream is now, and the
    # SETs of the other streams would wait for the next tick.
    stream_id = fixture.push_stream
    fixture.pusher.answer(PushOutcome::FAILED)
    jti = published
    transmitter.drain
    outbox = transmitter.outbox
    make_polled(stream_id)
    failing = [true]
    outbox.define_singleton_method(:change_delivery) do |*arguments, held: false|
      raise "postgresql://db.internal/outbox is away" if held && !failing.empty? && failing.clear

      super(*arguments, held: held)
    end
    fixture.clock.advance(60)
    delivery = { "method" => DeliveryMethod::PUSH.uri, "endpoint_url" => PUSH_URL }
    other_id = fixture.create({ "delivery" => delivery, "events_requested" => EVENTS }, token: OTHER_TOKEN)["stream_id"]
    later = publish.queued.to_h
    pushed = fixture.pusher.pushed.length
    transmitter.drain

    assert_empty failing
    found = outbox.find(ISSUER, stream_id, jti)

    assert found.push
    assert_same EntryStatus::PENDING, found.status
    assert_equal [1, fixture.clock.call + 5], [found.attempts, found.next_attempt_at]
    assert_includes found.last_error, "RuntimeError"
    refute_includes found.last_error, "db.internal"
    # the SET of the other stream went out with the same look
    assert_equal pushed + 1, fixture.pusher.pushed.length
    assert_same EntryStatus::DELIVERED, outbox.find(ISSUER, other_id, later[other_id]).status
    # and the lock of the streams is given back: the store is back, the SET goes to the poll
    fixture.clock.advance(5)
    transmitter.drain

    assert_empty outbox.all(ISSUER, EntryStatus::DEAD_LETTER)
    assert_equal [jti, later[stream_id]], fixture.poll(stream_id)["sets"].keys
  end

  # a stream that becomes a polled one while a SET for it is being pushed

  # One publishes for a pushed stream, and pushes at once, while the receiver has the stream
  # polled, again and again. Whichever is first: the SET is pushed, or it is there to be fetched,
  # and it is never given up or left where nobody delivers it. Not both. Python interleaves two
  # tasks at chosen moments; here two threads race in every third turn, and the other turns
  # have one of them go first, so that both orders are tried for certain.
  def test_set_published_while_its_stream_becomes_polled_is_pushed_or_fetched_and_not_both
    stream_id = fixture.push_stream
    fixture.pusher.define_singleton_method(:push) do |*arguments|
      sleep(0.001)
      super(*arguments)
    end
    publishing = lambda do
      published.tap { transmitter.drain }
    end
    polled_from_now_on = lambda do
      fixture.json("PATCH", "/streams",
                   { "stream_id" => stream_id, "delivery" => { "method" => DeliveryMethod::POLL.uri } })
    end
    outcomes = []
    24.times do |turn|
      before = fixture.pusher.pushed.length
      jti = case turn % 3
            when 0 then publishing.call.tap { polled_from_now_on.call }
            when 1 then polled_from_now_on.call.then { publishing.call }
            else
              change = Thread.new { polled_from_now_on.call }
              Thread.new { publishing.call }.value.tap { change.join }
            end
      # the next look of the drainer hands over what is left; a moment later, where the streams
      # were being changed when it looked first
      fixture.clock.advance(5)
      transmitter.drain
      fetched = fixture.poll(stream_id)["sets"].keys
      pushes = fixture.pusher.pushed.length - before

      assert_includes [[1, []], [0, [jti]]], [pushes, fetched], "turn #{turn}"
      outcomes << (pushes.zero? ? "fetched" : "pushed")

      assert_empty transmitter.outbox.all(ISSUER, EntryStatus::DEAD_LETTER)
      fixture.poll(stream_id, { "maxEvents" => 0, "ack" => fetched })
      fixture.json("PATCH", "/streams",
                   { "stream_id" => stream_id,
                     "delivery" => { "method" => DeliveryMethod::PUSH.uri, "endpoint_url" => PUSH_URL } })
    end

    assert_equal %w[fetched pushed], outcomes.uniq.sort, "both orders were tried"
  end

  def test_set_that_is_being_pushed_when_its_stream_becomes_polled_is_not_delivered_a_second_time
    stream_id = fixture.push_stream
    polled = []
    change = lambda do
      fixture.json("PATCH", "/streams",
                   { "stream_id" => stream_id, "delivery" => { "method" => DeliveryMethod::POLL.uri } })
      polled << fixture.poll(stream_id)["sets"]
    end
    fixture.pusher.define_singleton_method(:push) do |*arguments|
      change.call
      super(*arguments)
    end
    jti = published
    transmitter.drain

    # the push is finished first: the SET is not offered to the poll while it is under way
    assert_equal [{}], polled
    assert_same EntryStatus::DELIVERED, transmitter.outbox.find(ISSUER, stream_id, jti).status
    # nor afterwards: the receiver took it
    assert_empty fixture.poll(stream_id)["sets"]
    assert_equal 1, fixture.pusher.pushed.length
  end
end
