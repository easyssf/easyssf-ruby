# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# SsfStreamManagementTests and SsfStreamVerificationTests of the Java library,
# +receiver/stream_test.go+ of the Go port, +tests/test_stream.py+ of the Python port.
#
# Where a Python test replaces +client.delete_stream+ to count or to hold the deletions, the test
# here does it at the transport, with the interceptor of the client: the registrar may call the
# transmitter through a copy of its client (StreamClient#with_sleep).
class StreamTest < Minitest::Test
  include EasySsf
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  ManualClock = EasySsf::Testing::ManualClock
  CLIENT_ID = EasySsf::Testing::CLIENT_ID
  CLIENT_SECRET = EasySsf::Testing::CLIENT_SECRET

  def metadata_resolver(transmitter, client = transmitter.client)
    MetadataResolver.new(transmitter.issuer, nil, client, policy: UriPolicy.new)
  end

  def token_provider(transmitter)
    ClientCredentialsTokenProvider.new(transmitter.client, transmitter.token_url, CLIENT_ID, CLIENT_SECRET)
  end

  # +client+ is the connection the management API is called with, the one of the transmitter by
  # default; the metadata and the token come through the transmitter's own.
  def stream_client(transmitter, client = transmitter.client, retry_options: nil)
    StreamClient.new(metadata_resolver(transmitter), client, authorizer: token_provider(transmitter),
                                                             retry_options: retry_options)
  end

  def push_stream(*events)
    StreamRequest.push("https://app.example/ssf/push", authorization_header: "Bearer s3cr3t",
                                                       events_requested: events, description: "test stream")
  end

  def poll_stream
    StreamRequest.poll(events_requested: ["CaepSessionRevoked"])
  end

  # What a receiver asked for as a configuration, as it was one until 0.9.0.
  def configuration(request)
    StreamConfiguration.new(request.claims)
  end

  # Where the registrars of the tests log what they retry and give up on.
  def quiet
    @quiet ||= Logger.new(@log = StringIO.new)
  end

  def managed(transmitter, stream = ReceiverStream.new, desired = push_stream("CaepSessionRevoked"), **)
    StreamRegistrar.for_managed_stream(stream_client(transmitter), stream, desired, logger: quiet, **)
  end

  def test_manages_stream
    transmitter = TestTransmitter.new
    client = stream_client(transmitter)

    assert_empty client.streams
    created = client.create_stream(push_stream("CaepSessionRevoked"))
    stream_id = created.stream_id

    assert_equal transmitter.issuer, created.issuer
    assert_equal "#{CLIENT_ID}/#{stream_id}", created.audience[0]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], created.events_delivered
    refute created.claims["delivery"].key?("authorization_header"), "the transmitter does not echo the header"
    assert_equal 1, client.streams.size
    assert_equal stream_id, client.stream(stream_id).stream_id
    updated = client.update_stream(stream_id, StreamRequest.new(description: "changed"))

    assert_equal "changed", updated.description
    replaced = client.replace_stream(stream_id, push_stream("CaepCredentialChange"))

    assert_equal EventTypes::CAEP_CREDENTIAL_CHANGE, replaced.events_requested[0]
    status = client.status(stream_id)

    assert_equal StreamStatusValue::ENABLED, status.status
    paused = client.update_status(stream_id, StreamStatusValue::PAUSED, reason: "maintenance")

    assert_equal StreamStatusValue::PAUSED, paused.status
    client.add_subject(stream_id, Subjects.email("alice@example.com"), verified: true)

    assert_equal({ "format" => "email", "email" => "alice@example.com" }, transmitter.added_subjects[0])
    client.remove_subject(stream_id, Subjects.email("alice@example.com"))

    assert_equal 1, transmitter.removed_subjects.size
    client.request_verification(stream_id, state: "state-1")

    assert_equal "state-1", transmitter.verification_requests[0]
    client.delete_stream(stream_id)

    assert_empty client.streams
  end

  def test_reports_status_of_failed_calls
    transmitter = TestTransmitter.new
    client = stream_client(transmitter)
    raised = assert_raises(StreamError) { client.stream("missing") }

    assert_equal 404, EasySsf.stream_status_of(raised)
    assert_equal 404, raised.status
    assert_includes raised.message, "404"
    transmitter.set_available(false)
    raised = assert_raises(StreamError) { client.streams }

    assert_equal 503, EasySsf.stream_status_of(raised), "the cached token was used, the transmitter answered"
    raised = assert_raises(StreamError) { stream_client(transmitter).streams }

    assert_equal 0, EasySsf.stream_status_of(raised), "the token request failed, the transmitter was not called"
    refute_nil TransmitterUnavailableError.of(raised)
    assert_equal 0, EasySsf.stream_status_of(nil)
    assert_equal 0, EasySsf.stream_status_of(ArgumentError.new("x"))
  end

  # not in the Python suite: the error says what failed and why, and is found in a chain of causes
  def test_stream_error_carries_status_cause_and_detail
    cause = TransmitterUnavailableError.new("no token")
    error = StreamError.new(0, cause, "GET https://t.example/streams failed")

    # an exception that was never raised is one the application made: named by its type
    assert_equal "GET https://t.example/streams failed: EasySsf::TransmitterUnavailableError", error.message
    assert_equal "GET https://t.example/streams failed", error.detail
    assert_same cause, error.cause
    assert_equal "x failed with status 409", StreamError.new(409, nil, "x failed with status 409").message
    wrapped = HandlingError.new("handler", StreamError.new(409, nil, "conflict"))

    assert_equal 409, EasySsf.stream_status_of(wrapped)
    assert_kind_of EasySsf::Error, error
  end

  # not in the Python suite: the stream id replaces one the endpoint has, the rest of the endpoint
  # stays as the transmitter wrote it
  def test_stream_id_is_added_to_the_query_of_the_endpoint
    {
      "https://t.example/streams" => "https://t.example/streams?stream_id=a%2Fb+c",
      "https://t.example/streams?tenant=x%20y&stream_id=old" =>
        "https://t.example/streams?tenant=x%20y&stream_id=a%2Fb+c",
      "https://t.example/streams?" => "https://t.example/streams?stream_id=a%2Fb+c"
    }.each do |endpoint, expected|
      assert_equal expected, EasySsf::Internal.with_stream_id_query(endpoint, "a/b c")
    end
  end

  def test_refuses_stream_created_with_another_issuer
    transmitter = TestTransmitter.new
    transmitter.set_stream_issuer("https://other.example")
    raised = assert_raises(IssuerMismatchError) do
      stream_client(transmitter).create_stream(push_stream("CaepSessionRevoked"))
    end

    # what the transmitter returned is at the error and not in its message
    refute_includes raised.message, "https://other.example"
    assert_includes raised.message, "another issuer"
    assert_equal transmitter.issuer, raised.expected_issuer
    assert_equal "https://other.example", raised.stream.issuer
  end

  def test_registrar_deletes_stream_created_with_another_issuer_and_gives_up
    transmitter = TestTransmitter.new
    transmitter.set_stream_issuer("https://other.example")
    stream = ReceiverStream.new
    registrar = managed(transmitter, stream)
    registrar.start
    eventually(what: "the registrar gave up") { registrar.state.equal?(StreamRegistrarState::FAILED) }

    assert_includes registrar.last_error, "another issuer"
    refute_includes registrar.last_error, "other.example"
    assert_empty transmitter.streams
    assert_nil stream.configuration
    assert_includes @log.string, "Not using the SSF stream"
    registrar.stop
  end

  def test_refuses_existing_streams_with_another_issuer
    transmitter = TestTransmitter.new
    transmitter.set_stream_issuer("https://other.example")
    stream_id = transmitter.add_stream(poll_stream.claims)["stream_id"]
    client = stream_client(transmitter)

    assert_raises(IssuerMismatchError) { client.stream(stream_id) }
    assert_raises(IssuerMismatchError) { client.streams }
    assert_raises(IssuerMismatchError) { client.update_stream(stream_id, StreamRequest.new(description: "x")) }
    assert_raises(IssuerMismatchError) { client.replace_stream(stream_id, poll_stream) }
  end

  def test_registrar_gives_up_on_existing_stream_with_another_issuer_without_deleting_it
    transmitter = TestTransmitter.new
    transmitter.set_stream_issuer("https://other.example")
    stream_id = transmitter.add_stream(poll_stream.claims)["stream_id"]
    [
      StreamRegistrar.for_existing_stream(stream_client(transmitter), ReceiverStream.new, stream_id, logger: quiet),
      managed(transmitter, ReceiverStream.new, poll_stream)
    ].each do |registrar|
      registrar.start
      eventually(what: "the registrar gave up") { registrar.state.equal?(StreamRegistrarState::FAILED) }
      registrar.stop

      assert_includes registrar.last_error, "another issuer"
      refute_includes registrar.last_error, "other.example"
      assert_nil registrar.stream.stream_id
      # the stream is not this registrar's to delete
      assert_equal 1, transmitter.streams.size
    end
  end

  def test_obtains_new_access_token_when_the_transmitter_rejects_the_current_one
    transmitter = TestTransmitter.new
    client = stream_client(transmitter)
    client.streams
    transmitter.expire_access_tokens
    client.streams

    assert_equal 2, transmitter.token_requests
  end

  def test_registrar_creates_stream
    transmitter = TestTransmitter.new
    stream = ReceiverStream.new
    registrar = managed(transmitter, stream)

    assert_same StreamRegistrarState::NOT_STARTED, registrar.state
    assert_equal "not_started", registrar.state.to_s
    assert_nil registrar.last_error
    registered = registrar.register

    assert_same StreamRegistrarState::REGISTERED, registrar.state
    assert_equal registered.stream_id, stream.stream_id
    assert_equal 1, stream.audience.size
    assert_equal 1, transmitter.streams.size
    assert_same registered, registrar.current
    assert_same stream, registrar.stream
    assert_predicate registrar, :manages_stream?
  end

  def test_registrar_tells_its_listeners_once_the_stream_is_registered
    transmitter = TestTransmitter.new
    stream = ReceiverStream.new
    registrar = managed(transmitter, stream)
    told = Queue.new
    # the listener is told on the thread of the registrar, which runs while it is: asked there,
    # as the registration may be over before start returned
    registrar.add_listener(->(registered) { told << [registered.stream_id, registrar.running?] })
    registrar.add_listener { |registered| told << registered.stream_id }
    registrar.start
    eventually(what: "the listeners were told") { told.size == 2 }

    assert_equal [stream.stream_id, true], told.pop
    assert_equal stream.stream_id, told.pop
    registrar.stop

    refute_predicate registrar, :running?
    assert_raises(ArgumentError) { registrar.add_listener("not callable") }
  end

  def test_registrar_reuses_existing_stream
    transmitter = TestTransmitter.new
    existing = transmitter.add_stream(push_stream("CaepSessionRevoked").claims)
    registered = managed(transmitter).register

    assert_equal existing["stream_id"], registered.stream_id
    assert_equal 1, transmitter.streams.size
  end

  def test_registrar_updates_requested_events_of_existing_stream
    transmitter = TestTransmitter.new
    existing = transmitter.add_stream(push_stream("CaepSessionRevoked").claims)
    registrar = managed(transmitter, ReceiverStream.new, push_stream("CaepSessionRevoked", "CaepCredentialChange"))
    registered = registrar.register

    assert_equal existing["stream_id"], registered.stream_id
    assert_equal 2, registered.events_requested.size
    assert_equal 1, transmitter.streams.size
  end

  def test_registrar_changes_delivery_of_the_only_stream_the_transmitter_allows
    transmitter = TestTransmitter.new
    existing = transmitter.add_stream(poll_stream.claims)
    registered = managed(transmitter).register

    assert_equal existing["stream_id"], registered.stream_id
    assert_equal PUSH_URI, registered.delivery_method_uri
    assert_equal "https://app.example/ssf/push", registered.delivery_endpoint_url
  end

  def test_registrar_looks_up_stream_created_at_the_transmitter
    transmitter = TestTransmitter.new
    existing = transmitter.add_stream(poll_stream.claims)
    stream_id = existing["stream_id"]
    stream = ReceiverStream.new
    registrar = StreamRegistrar.for_existing_stream(stream_client(transmitter), stream, stream_id)

    refute_predicate registrar, :manages_stream?
    registrar.register

    assert_equal stream_id, stream.stream_id
    assert_equal transmitter.poll_url, stream.poll_endpoint_url
    missing = StreamRegistrar.for_existing_stream(stream_client(transmitter), ReceiverStream.new, "missing")
    raised = assert_raises(StreamError) { missing.register }

    assert_equal 404, EasySsf.stream_status_of(raised)
  end

  def test_registrar_retries_in_the_background_until_the_transmitter_answers
    transmitter = TestTransmitter.new
    transmitter.set_available(false)
    stream = ReceiverStream.new
    registrar = managed(transmitter, stream, initial_retry_delay: 0.02)
    registrar.start
    eventually(what: "a failed attempt") { !registrar.last_error.nil? }

    assert_same StreamRegistrarState::REGISTERING, registrar.state
    transmitter.set_available(true)
    eventually(what: "the registration") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }

    assert_nil registrar.last_error
    refute_nil stream.stream_id
    registrar.stop
  end

  def test_registrar_deletes_managed_stream_on_shutdown_if_asked
    transmitter = TestTransmitter.new
    registrar = managed(transmitter, delete_on_shutdown: true)
    registrar.start
    eventually(what: "the registration") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }

    assert_equal 1, transmitter.streams.size, "created"
    registrar.stop

    assert_empty transmitter.streams, "deleted"
    # not asked: the stream stays
    keep = managed(transmitter)
    keep.register
    keep.stop

    assert_equal 1, transmitter.streams.size, "kept"
  end

  def test_stop_deletes_only_the_stream_published_since_the_last_stop
    transmitter = TestTransmitter.new
    deletes = 0
    counting = EasySsf::Testing.client_for(transmitter) do |request|
      deletes += 1 if request.http_method == "DELETE"
      nil
    end
    registrar = StreamRegistrar.for_managed_stream(
      stream_client(transmitter, counting), ReceiverStream.new, push_stream("CaepSessionRevoked"),
      delete_on_shutdown: true, initial_retry_delay: 0.01, logger: quiet
    )
    registrar.register
    registrar.stop

    assert_empty transmitter.streams, "deleted"
    assert_equal 1, deletes
    registrar.stop

    assert_equal 1, deletes, "not deleted again"
    # started again, stopped before the registration completed: the old stream is not deleted again
    transmitter.set_available(false)
    registrar.start
    registrar.stop

    assert_equal 1, deletes, "nothing published since the last stop"
  end

  def test_stream_whose_deletion_is_under_way_is_not_adopted_by_the_next_registration
    transmitter = TestTransmitter.new
    deleting = Queue.new
    proceed = Queue.new
    slow = EasySsf::Testing.client_for(transmitter) do |request|
      if request.http_method == "DELETE"
        deleting << true
        proceed.pop
      end
      nil
    end
    stream = ReceiverStream.new
    registrar = StreamRegistrar.for_managed_stream(
      stream_client(transmitter, slow), stream, push_stream("CaepSessionRevoked"), delete_on_shutdown: true
    )
    registrar.register
    deleted = stream.stream_id
    stopping = Thread.new { registrar.stop }
    deleting.pop
    starting = Thread.new { registrar.start }
    during(duration: 0.05, what: "start to wait for stop") { !registrar.running? }
    proceed << true
    stopping.join
    starting.join
    eventually(what: "the registration") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }

    refute_includes [nil, deleted], stream.stream_id, "a new stream, not the deleted one"
    assert_equal([stream.stream_id], transmitter.streams.map { |registered| registered["stream_id"] })
    proceed << true
    registrar.stop
  end

  def test_registrar_starts_again_after_the_context_of_start_was_cancelled
    # there is no context to cancel with threads: stop ends the thread of start, and start works again
    transmitter = TestTransmitter.new
    transmitter.set_available(false)
    stream = ReceiverStream.new
    registrar = managed(transmitter, stream, initial_retry_delay: 0.01)
    registrar.start

    assert_predicate registrar, :running?
    registrar.start # a second start while running does nothing
    registrar.stop

    refute_predicate registrar, :running?, "stop waits for the thread"
    transmitter.set_available(true)
    registrar.start
    eventually(what: "the stream") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }
    registrar.stop
  end

  # not in the Python suite, where stop cancels the task wherever it waits: stop wakes the thread
  # from the wait between two attempts
  def test_stop_interrupts_the_wait_between_two_attempts
    transmitter = TestTransmitter.new
    transmitter.set_available(false)
    registrar = managed(transmitter, initial_retry_delay: 3600)
    registrar.start
    eventually(what: "a failed attempt") { !registrar.last_error.nil? }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    registrar.stop

    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 2
    refute_predicate registrar, :running?
    assert_same StreamRegistrarState::REGISTERING, registrar.state
    # the transmitter is back, but nobody tries again
    transmitter.set_available(true)
    during(duration: 0.05, what: "no further attempt") { transmitter.streams.empty? }
  end

  # not in the Python suite, for the same reason: stop wakes the thread from the backoff of a call
  # that is being tried again, and the call is not tried again
  def test_stop_interrupts_the_backoff_of_a_call_that_is_tried_again
    transmitter = TestTransmitter.new
    attempts = Queue.new
    failing = EasySsf::Testing.client_for(transmitter) do |request|
      next unless request.path.end_with?("/ssf/streams")

      attempts << request.http_method
      503
    end
    patient = RetryOptions.new(max_retries: 10, initial_backoff: 3600, max_backoff: 3600)
    stream = ReceiverStream.new
    registrar = StreamRegistrar.for_managed_stream(
      stream_client(transmitter, failing, retry_options: patient), stream, push_stream("CaepSessionRevoked"),
      initial_retry_delay: 3600, logger: quiet
    )
    registrar.start
    eventually(what: "the first attempt") { attempts.size == 1 }

    assert_nil registrar.last_error, "the call is still being tried"
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    registrar.stop

    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 2
    assert_equal 1, attempts.size, "not tried again"
    assert_nil registrar.last_error, "a stopped registration reports no error of its own"
    assert_nil stream.configuration
  end

  # not in the Python suite, where the cancelled task abandons its request: a thread finishes the
  # call it is in. What it registered after stop is not published, and a stream it created is
  # deleted again if the registrar deletes its stream on shutdown.
  def test_registration_that_completes_after_stop_publishes_nothing
    [true, false].each do |delete_on_shutdown|
      transmitter = TestTransmitter.new
      creating = Queue.new
      proceed = Queue.new
      held = EasySsf::Testing.client_for(transmitter) do |request|
        if request.http_method == "POST" && request.path.end_with?("/ssf/streams")
          creating << true
          proceed.pop
        end
        nil
      end
      stream = ReceiverStream.new
      told = []
      registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter, held), stream, push_stream("CaepSessionRevoked"),
        delete_on_shutdown: delete_on_shutdown, logger: quiet
      )
      registrar.add_listener { |registered| told << registered }
      registrar.start
      creating.pop
      stopping = Thread.new { registrar.stop }
      during(duration: 0.05, what: "stop to wait for the call") { stopping.alive? }
      proceed << true
      stopping.join

      assert_nil stream.configuration, "published after stop"
      assert_empty told
      assert_same StreamRegistrarState::REGISTERING, registrar.state
      refute_predicate registrar, :running?
      assert_equal delete_on_shutdown ? 0 : 1, transmitter.streams.size
    end
  end

  def test_stream_comparison_helpers
    push = configuration(push_stream("CaepSessionRevoked"))

    assert EasySsf.has_desired_events?(push, configuration(push_stream(EventTypes::CAEP_SESSION_REVOKED)))
    refute EasySsf.has_desired_events?(push, configuration(push_stream("CaepSessionRevoked", "CaepCredentialChange")))
    assert EasySsf.has_desired_delivery?(push, configuration(push_stream("CaepCredentialChange")))
    refute EasySsf.has_desired_delivery?(push, configuration(StreamRequest.push("https://other.example/push")))
    poll = configuration(poll_stream)

    assert EasySsf.has_desired_delivery?(
      poll, StreamConfiguration.new({ "delivery" => { "method" => poll.delivery_method_uri, "endpoint_url" => "x" } })
    )
    refute EasySsf.has_desired_delivery?(poll, push)
    changes = EasySsf.changes_for(push)

    assert_equal(
      {
        "delivery" => push.claims["delivery"], "events_requested" => [EventTypes::CAEP_SESSION_REVOKED],
        "description" => "test stream"
      },
      changes
    )
    refute EasySsf.changes_for(configuration(poll_stream)).key?("description")
  end

  def test_receiver_stream_holds_what_is_known
    stream = ReceiverStream.new

    assert_nil stream.configuration
    # nil where Python has ""
    assert_nil stream.stream_id
    assert_empty stream.audience
    assert_nil stream.poll_endpoint_url
    stream.configuration = StreamConfiguration.new(
      { "stream_id" => "s-1", "aud" => "a", "delivery" => { "method" => PUSH_URI } }
    )

    assert_equal "s-1", stream.stream_id
    assert_equal ["a"], stream.audience
    assert_nil stream.poll_endpoint_url, "push delivery"
    polled = ReceiverStream.new(
      StreamConfiguration.new({ "delivery" => { "method" => POLL_URI, "endpoint_url" => "https://t.example/poll" } })
    )

    assert_equal "https://t.example/poll", polled.poll_endpoint_url
  end

  # -- SsfStreamVerificationTests ----------------------------------------------------------------------

  def context_of(claims)
    token = EventToken.from_claims(claims)

    refute_nil token
    EventContext.new(token, DeliveryMethod::PUSH)
  end

  def verification_event(stream_id, state)
    event = {}
    event["state"] = state unless state.nil?
    claims = {
      "jti" => "1", "iss" => "https://t.example", "iat" => 1,
      "events" => { EventTypes::SSF_STREAM_VERIFICATION => event }
    }
    claims["sub_id"] = Subjects.opaque(stream_id) unless stream_id.nil?
    context_of(claims)
  end

  def for_stream(stream_id)
    StreamVerification.new(-> { stream_id })
  end

  def code(error)
    rejected = RejectedError.of(error)

    refute_nil rejected, "not rejected: #{error.inspect}"
    rejected.code
  end

  def test_accepts_verification_event_that_echoes_the_requested_state
    verification = for_stream("s-1")
    state = verification.new_state

    assert_predicate verification, :pending?
    verification.check(verification_event("s-1", state))

    refute_predicate verification, :pending?, "answered"
  end

  def test_rejects_verification_event_with_another_state_than_the_requested_one
    verification = for_stream("s-1")
    verification.new_state
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-1", "other")) }

    assert_equal ErrorCode::INVALID_STATE, code(raised)
    assert_predicate verification, :pending?, "the request stays pending"
  end

  def test_accepts_verification_event_initiated_by_the_transmitter
    verification = for_stream("s-1")
    verification.check(verification_event("s-1", nil))
    verification.new_state
    verification.check(verification_event("s-1", nil))
    # an empty state is none
    verification.check(verification_event("s-1", ""))

    assert_predicate verification, :pending?
  end

  def test_accepts_state_when_no_verification_was_requested_unless_strict
    for_stream("s-1").check(verification_event("s-1", "transmitter-state"))
    strict = StreamVerification.new(-> { "s-1" }, reject_unrequested_state: true)
    raised = assert_raises(RejectedError) { strict.check(verification_event("s-1", "transmitter-state")) }

    assert_equal ErrorCode::INVALID_STATE, code(raised)
  end

  def test_rejects_verification_event_about_another_stream
    verification = for_stream("s-1")
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-2", nil)) }

    assert_equal ErrorCode::INVALID_REQUEST, code(raised)
    # an iss_sub subject is not a stream either
    claims = {
      "jti" => "1", "iss" => "i", "iat" => 1, "sub_id" => Subjects.iss_sub("i", "s-1"),
      "events" => { EventTypes::SSF_STREAM_VERIFICATION => {} }
    }
    raised = assert_raises(RejectedError) { verification.check(context_of(claims)) }

    assert_equal ErrorCode::INVALID_REQUEST, code(raised)
  end

  def test_rejects_verification_event_without_subject_id
    raised = assert_raises(RejectedError) { for_stream("s-1").check(verification_event(nil, nil)) }

    assert_equal ErrorCode::INVALID_REQUEST, code(raised)
  end

  def test_does_not_check_the_stream_while_it_is_unknown
    verification = StreamVerification.new(nil)
    verification.check(verification_event("whatever", nil))
    verification.check(verification_event(nil, nil))
    # the stream of the receiver before it is registered: nil, or "" as the Python port has it
    [ReceiverStream.new.method(:stream_id), -> { "" }].each do |unknown|
      StreamVerification.new(unknown).check(verification_event("whatever", nil))
    end
    StreamVerification.new { nil }.check(verification_event(nil, nil))
    assert_raises(ArgumentError) { StreamVerification.new("s-1") }
  end

  def test_ignores_other_events
    verification = for_stream("s-1")
    verification.new_state
    claims = {
      "jti" => "1", "iss" => "i", "iat" => 1, "sub_id" => Subjects.iss_sub("i", "alice"),
      "events" => { EventTypes::CAEP_SESSION_REVOKED => { "state" => "x" } }
    }
    verification.check(context_of(claims))

    assert_predicate verification, :pending?
  end

  def test_request_verification_remembers_the_state_until_answered
    transmitter = TestTransmitter.new
    client = stream_client(transmitter)
    created = client.create_stream(push_stream("CaepSessionRevoked"))
    verification = for_stream(created.stream_id)
    state = verification.request_verification(client, created.stream_id)

    assert_equal [state], transmitter.verification_requests
    assert_predicate verification, :pending?
    verification.check(verification_event(created.stream_id, state))

    refute_predicate verification, :pending?
    # a failed request forgets the state
    transmitter.set_available(false)
    assert_raises(StreamError) { verification.request_verification(client, created.stream_id) }
    refute_predicate verification, :pending?
  end

  # not in the Python suite: a state that is not a string is compared as its JSON, and the states
  # are answered once, whichever thread asks
  def test_states_are_answered_once
    verification = for_stream("s-1")
    states = Array.new(20) { verification.new_state }
    answered = Queue.new
    threads = states.flat_map do |state|
      Array.new(2) do
        Thread.new do
          verification.check(verification_event("s-1", state))
          answered << state
        rescue RejectedError
          nil
        end
      end
    end
    threads.each(&:join)

    refute_predicate verification, :pending?
    assert_operator answered.size, :>=, 20
    verification.check(verification_event("s-1", 42))
    verification.new_state
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-1", { "a" => 1 })) }

    assert_equal ErrorCode::INVALID_STATE, code(raised)
  end

  def test_processor_rejects_invalid_verification_event_without_handling_or_remembering_it
    transmitter = TestTransmitter.new
    verification = for_stream("s-1")
    handled = []
    verifier = JwtVerifier.new(
      transmitter.issuer, HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url),
      EasySsf.default_verifier_options.with(expected_audiences: [EasySsf::Testing::AUDIENCE])
    )
    options = ProcessorOptions.new(stream_verifications: ->(_issuer) { verification.method(:check) }, logger: quiet)
    processor = Processor.new(verifier, dedup_store: InMemoryJtiDedupStore.new(10), options: options)
                         .add_handler(->(context) { handled << context })
    verification.new_state
    encoded = transmitter.sign_set(
      transmitter.set_claims_with_payload("SsfStreamVerification", Subjects.opaque("s-1"), { "state" => "unexpected" })
    )
    raised = assert_raises(RejectedError) { processor.process(encoded, DeliveryMethod::PUSH) }

    assert_equal ErrorCode::INVALID_STATE, code(raised)
    assert_empty handled
    # a valid one is handled, and the SET was not remembered as processed by the rejection
    encoded = transmitter.sign_set(
      transmitter.set_claims_with_payload("SsfStreamVerification", Subjects.opaque("s-1"), nil)
    )
    processor.process(encoded, DeliveryMethod::PUSH)

    assert_equal 1, handled.size
  end

  # not in the Python suite, the part of the test above that needs no processor: the verification
  # rejects the SET of the transmitter with an unexpected state and accepts the one without
  def test_rejects_invalid_verification_event_of_the_transmitter
    transmitter = TestTransmitter.new
    verification = for_stream("s-1")
    verification.new_state
    claims = transmitter.set_claims_with_payload(
      "SsfStreamVerification", Subjects.opaque("s-1"), { "state" => "unexpected" }
    )
    raised = assert_raises(RejectedError) { verification.check(context_of(claims)) }

    assert_equal ErrorCode::INVALID_STATE, code(raised)
    verification.check(context_of(transmitter.set_claims_with_payload("SsfStreamVerification", Subjects.opaque("s-1"),
                                                                      nil)))

    assert_predicate verification, :pending?
  end

  # A client that answers the calls to the stream configuration endpoint itself and passes the
  # others on to the transmitter; the +Answering+ transport of the Python tests. +method+ is the
  # HTTP method that is answered, +nil+ for any; the block is given the request body and returns
  # the response body.
  def answering(transmitter, method, status)
    EasySsf::Testing.client_for(transmitter) do |request|
      next nil unless request.path.end_with?("/ssf/streams") && [nil, request.http_method].include?(method)

      EasySsf::Testing::Response.new(status, {}, yield(request.body))
    end
  end

  def test_failed_call_does_not_report_the_body_of_the_transmitter_as_it_is
    transmitter = TestTransmitter.new
    # a transmitter that echoes the rejected stream configuration with its error
    echoing = answering(transmitter, "POST", 400) do |request|
      '{"err": "invalid_stream", "description": "The delivery with Bearer s3cr3t is not acceptable", ' \
        "\"stream\": #{request}}"
    end
    raised = assert_raises(StreamError) do
      stream_client(transmitter, echoing).create_stream(push_stream("CaepSessionRevoked"))
    end

    assert_equal 400, EasySsf.stream_status_of(raised)
    message = raised.message

    refute_includes message, "s3cr3t", "the Authorization header of the push endpoint is in the message"
    refute_includes message, "authorization_header"
    # neither the description, which is text of the transmitter, nor a code that is none
    refute_includes message, "not acceptable"
    refute_includes message, "invalid_stream"
    assert_equal "POST at the configuration endpoint of the transmitter failed with status 400", message
    # a body that is no error document is left out
    plain = answering(transmitter, nil, 502) { "<html>Bad Gateway</html>" }
    raised = assert_raises(StreamError) { stream_client(transmitter, plain).streams }

    refute_includes raised.message, "html"
    assert raised.message.end_with?("failed with status 502")
  end

  def test_error_of_a_failed_call_is_the_code_and_description_of_oauth_too_and_not_longer_than_a_log_line
    transmitter = TestTransmitter.new
    document = JSON.generate({ "error" => "access_denied", "error_description" => "x" * 1000, "other" => "left out" })
    refusing = answering(transmitter, nil, 403) { document }
    raised = assert_raises(StreamError) { stream_client(transmitter, refusing).streams }
    message = raised.message

    # the error code if it is one that is known, and no description
    assert message.end_with?("failed with status 403: access_denied"), message
    refute_includes message, "xxx"
    refute_includes message, "left out"
    refute_includes message, transmitter.issuer
  end

  def test_rejected_access_token_of_a_stream_call_is_not_sent_again_when_there_is_no_other
    transmitter = TestTransmitter.new
    stale = Authorizers.new(StaticHeaders.new({ "X-Tenant" => "acme" }), BearerToken.new(FixedToken.new("stale")))
    client = StreamClient.new(metadata_resolver(transmitter), transmitter.client, authorizer: stale)
    # the metadata is resolved with the first call
    assert_raises(StreamError) { client.streams }
    before = transmitter.requests
    raised = assert_raises(StreamError) { client.streams }

    assert_equal 401, EasySsf.stream_status_of(raised)
    assert_equal 1, transmitter.requests - before, "the same token was sent once"
  end

  def test_registrar_sends_a_changed_authorization_header_to_the_existing_stream
    transmitter = TestTransmitter.new
    register = lambda do |header|
      desired = StreamRequest.push("https://app.example/ssf/push", authorization_header: header,
                                                                   events_requested: ["CaepSessionRevoked"],
                                                                   description: "test stream")
      managed(transmitter, ReceiverStream.new, desired).register.stream_id
    end
    stream_id = register.call("Bearer first")

    assert_equal "Bearer first", transmitter.push_authorization_header(stream_id), "created with the header"
    # the transmitter keeps the header to itself, so the registrar cannot tell that it changed:
    # the delivery is sent again
    assert_equal stream_id, register.call("Bearer second")
    assert_equal "Bearer second", transmitter.push_authorization_header(stream_id)
    assert_equal 1, transmitter.streams.size
    # a stream without a header to expect is only looked up
    before = transmitter.requests
    register.call(nil)

    assert_equal 3, transmitter.requests - before, "metadata, token, list"
  end

  def test_registrar_takes_the_authorization_header_for_sent_only_when_the_transmitter_returns_it
    stream = lambda do |header|
      configuration(StreamRequest.push("https://app.example/ssf/push", authorization_header: header,
                                                                       events_requested: ["CaepSessionRevoked"]))
    end

    assert EasySsf.has_desired_authorization_header?(stream.call("Bearer a"), stream.call("Bearer a"))
    refute EasySsf.has_desired_authorization_header?(stream.call("Bearer a"), stream.call("Bearer b"))
    # another one, of the same length or not. Python has a header with a surrogate without its
    # pair as well, which a String out of the json gem cannot hold
    ["Bearer ab", "Bearer", "Bearer \u00e9"].each do |other|
      refute EasySsf.has_desired_authorization_header?(stream.call("Bearer a"), stream.call(other)), other
      refute EasySsf.has_desired_authorization_header?(stream.call(other), stream.call("Bearer a")), other
    end

    refute EasySsf.has_desired_authorization_header?(stream.call(nil), stream.call("Bearer b")),
           "kept to itself, or not set"
    assert EasySsf.has_desired_authorization_header?(stream.call("Bearer a"), stream.call(nil)), "no header to expect"
    assert EasySsf.has_desired_authorization_header?(configuration(poll_stream), stream.call(nil))
  end

  def test_unanswered_verification_request_is_forgotten_after_its_lifetime
    clock = ManualClock.new
    verification = StreamVerification.new(-> { "s-1" }, clock: clock)
    verification.new_state
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-1", "other")) }

    assert_equal ErrorCode::INVALID_STATE, code(raised), "rejected while the request is waited for"
    clock.advance(EasySsf::DEFAULT_PENDING_STATE_LIFETIME + 1)

    refute_predicate verification, :pending?, "forgotten"
    # the answer went to another instance, say: events with another state are accepted again
    verification.logger = quiet
    verification.check(verification_event("s-1", "other"))
    # and the state itself is one the receiver did not ask for
    strict = StreamVerification.new(-> { "s-1" }, clock: clock, reject_unrequested_state: true,
                                                  pending_state_lifetime: 60)
    state = strict.new_state
    clock.advance(61)
    raised = assert_raises(RejectedError) { strict.check(verification_event("s-1", state)) }

    assert_equal ErrorCode::INVALID_STATE, code(raised), "expired"
  end

  def test_keeps_the_most_recent_verification_requests_only
    clock = ManualClock.new
    verification = StreamVerification.new(-> { "s-1" }, clock: clock, reject_unrequested_state: true)
    first = verification.new_state
    clock.advance(1)
    second = verification.new_state
    (EasySsf::MAX_PENDING_VERIFICATION_STATES - 1).times do
      clock.advance(0.001)
      verification.new_state
    end
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-1", first)) }

    assert_equal ErrorCode::INVALID_STATE, code(raised), "the request that was sent first made room"
    verification.check(verification_event("s-1", second))
  end

  def test_verification_set_that_is_delivered_again_is_not_rejected_for_its_used_state
    clock = ManualClock.new
    verification = StreamVerification.new(-> { "s-1" }, clock: clock, reject_unrequested_state: true)
    state = verification.new_state
    verification.new_state
    verification.check(verification_event("s-1", state))
    # a handler failed on the SET, or it is a duplicate: delivered again, while another request
    # is pending
    verification.check(verification_event("s-1", state))

    assert_predicate verification, :pending?, "the other request is still pending"
    clock.advance(EasySsf::DEFAULT_PENDING_STATE_LIFETIME + 1)
    raised = assert_raises(RejectedError) { verification.check(verification_event("s-1", state)) }

    assert_equal ErrorCode::INVALID_STATE, code(raised), "only for the lifetime of a verification request"
  end

  def test_registrar_sends_a_changed_additional_property_to_the_existing_stream
    transmitter = TestTransmitter.new
    priority = "https://vendor.example/priority"
    desired = StreamRequest.push("https://app.example/ssf/push", events_requested: ["CaepSessionRevoked"])
    register = ->(request) { managed(transmitter, ReceiverStream.new, request).register }
    stream_id = register.call(desired.with_property(priority, "low")).stream_id
    # the same again is the stream as it is
    before = transmitter.requests

    assert_equal stream_id, register.call(desired.with_property(priority, "low")).stream_id
    assert_equal 3, transmitter.requests - before, "metadata, token, list"

    stream = register.call(desired.with_property(priority, "high"))

    assert_equal stream_id, stream.stream_id
    assert_equal 1, transmitter.streams.length
    assert_equal "high", transmitter.streams[0][priority]
  end

  def test_registrar_needs_a_delivery_to_manage_a_stream
    refused = assert_raises(ArgumentError) { managed(TestTransmitter.new, ReceiverStream.new, StreamRequest.new) }

    assert_includes refused.message, "delivery"
  end

  # What Kernel#warn wrote, with the deprecation warnings on.
  def deprecations(&)
    before = Warning[:deprecated]
    Warning[:deprecated] = true
    _, warnings = capture_io(&)
    warnings
  ensure
    Warning[:deprecated] = before
  end

  def test_stream_configuration_is_still_taken_where_a_request_is_asked_for
    # as until 0.9.0, deprecated: all members are sent as they are
    transmitter = TestTransmitter.new
    client = stream_client(transmitter)
    asked = StreamConfiguration.new(push_stream("CaepSessionRevoked").claims.merge("x-vendor" => 1))
    created = nil

    assert_includes deprecations { created = client.create_stream(asked) }, "create_stream"
    assert_equal 1, transmitter.streams[0]["x-vendor"]
    updated = nil
    warnings = deprecations { updated = client.update_stream(created.stream_id, { "description" => "changed" }) }

    assert_includes warnings, "update_stream"
    assert_equal "changed", updated.description
    warnings = deprecations do
      client.replace_stream(created.stream_id, configuration(push_stream("CaepCredentialChange")))
    end

    assert_includes warnings, "replace_stream"

    other = TestTransmitter.new
    registrar = nil

    assert_includes deprecations { registrar = managed(other, ReceiverStream.new, asked) }, "for_managed_stream"
    stream = nil

    assert_empty deprecations { stream = registrar.register }, "the caller was told when it gave the configuration"
    assert_equal 1, other.streams[0]["x-vendor"]
    # and an update sends its delivery, events and description
    changed = StreamConfiguration.new(push_stream("CaepCredentialChange").claims.merge("x-vendor" => 2))
    deprecations { registrar = managed(other, ReceiverStream.new, changed) }

    assert_equal stream.stream_id, registrar.register.stream_id
    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], other.streams[0]["events_requested"]
  end
end
