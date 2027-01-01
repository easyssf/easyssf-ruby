# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"

# The event context, the handlers and the errors: tests/test_event.py of the Python port,
# receiver/event.go and errors.go of the Go port.
#
# Left out, because they test what only Python has (async versus sync callables):
# test_a_sync_callable_runs_in_a_worker_thread (a callable runs on the calling thread here, see
# test_a_callable_runs_on_the_calling_thread), test_a_sync_callable_returning_an_awaitable_is_awaited
# and test_handlers_run_concurrently_on_the_loop.
class EventTest < Minitest::Test
  SESSION_REVOKED = EasySsf::EventTypes::CAEP_SESSION_REVOKED
  Subjects = EasySsf::Subjects

  # A handler that records the contexts it was given.
  class Recording
    attr_reader :seen

    def initialize
      @seen = []
    end

    def handle(context)
      @seen << context
    end
  end

  # A callable object that records the threads it was called on.
  class RecordingCallable
    attr_reader :threads

    def initialize
      @threads = []
    end

    def call(_context)
      @threads << Thread.current
    end
  end

  def context(claims, delivery = EasySsf::DeliveryMethod::PUSH)
    token = EasySsf::EventToken.from_claims(claims)

    refute_nil token
    EasySsf::EventContext.new(token, delivery)
  end

  def set_with(events, claims = {})
    { "jti" => "1", "iss" => "https://t.example", "iat" => 1_700_000_000, "events" => events }.merge(claims)
  end

  def on_event(context)
    (@on_event_seen ||= []) << context.event_token.jti
  end

  # EventContext

  def test_context_exposes_the_token_and_the_delivery
    ctx = context(set_with({ SESSION_REVOKED => {} }), EasySsf::DeliveryMethod::POLL)

    assert_equal "1", ctx.event_token.jti
    assert_same EasySsf::DeliveryMethod::POLL, ctx.delivery_method
    assert_equal "https://t.example::1", ctx.idempotency_key
    assert_equal ["https://t.example", "1"], ctx.identity
    assert_same ctx.event_token.identity, ctx.identity
    assert_predicate ctx, :frozen?
    # Ruby only: the delivery is accepted by name as well
    assert_same EasySsf::DeliveryMethod::PUSH, context(set_with({ SESSION_REVOKED => {} }), :push).delivery_method
  end

  def test_finds_events_by_alias_and_uri
    ctx = context(
      set_with(
        { SESSION_REVOKED => { "event_timestamp" => 5 }, "https://events.acme.example/login" => [] },
        "sub_id" => Subjects.opaque("x")
      )
    )

    assert ctx.has_event?("CaepSessionRevoked")
    assert ctx.has_event?(SESSION_REVOKED)
    refute ctx.has_event?("CaepCredentialChange")
    assert_equal({ "event_timestamp" => 5 }, ctx.event("CaepSessionRevoked"))
    assert_equal({ "event_timestamp" => 5 }, ctx.event(SESSION_REVOKED))
    assert_equal [SESSION_REVOKED, "https://events.acme.example/login"], ctx.event_types
  end

  def test_vendor_event_types_are_addressed_by_uri
    ctx = context(
      set_with({ "https://events.acme.example/login" => { "ip" => "1.2.3.4" } }, "sub_id" => Subjects.opaque("x"))
    )

    assert ctx.has_event?("https://events.acme.example/login")
    assert_equal({ "ip" => "1.2.3.4" }, ctx.event("https://events.acme.example/login"))
    # a payload that is not an object has no payload
    ctx = context(set_with({ "https://events.acme.example/list" => [1] }))

    assert ctx.has_event?("https://events.acme.example/list")
    assert_nil ctx.event("https://events.acme.example/list")
    assert_nil ctx.event("https://events.acme.example/absent")
  end

  def test_subject_is_taken_from_sub_id
    ctx = context(
      set_with(
        { SESSION_REVOKED => { "subject" => Subjects.email("ignored@example.com") } },
        "sub_id" => Subjects.complex_subject(
          user: Subjects.iss_sub("https://idp.example", "alice"), session: Subjects.opaque("s1")
        )
      )
    )

    assert_equal "alice", ctx.subject.sub
    assert_equal "s1", ctx.subject.session_id
    # the top-level claim wins over the subject of the payload, which earlier drafts used
    assert_same ctx.subject, ctx.subject_for("CaepSessionRevoked")
    assert_nil ctx.subject_for("CaepSessionRevoked").email
  end

  def test_subject_falls_back_to_event_subject_of_early_drafts
    ctx = context(set_with({ SESSION_REVOKED => { "subject" => Subjects.email("alice@example.com") } }))

    assert_empty ctx.subject
    assert_equal "alice@example.com", ctx.subject_for("CaepSessionRevoked").email
    assert_equal "alice@example.com", ctx.subject_for(SESSION_REVOKED).email
    assert_empty ctx.subject_for("CaepCredentialChange")
    # a subject member that is not an object is no subject
    ctx = context(set_with({ SESSION_REVOKED => { "subject" => "alice" } }))

    assert_empty ctx.subject_for("CaepSessionRevoked")
  end

  def test_event_timestamp_in_seconds_or_milliseconds_else_issued_at
    ctx = context(
      set_with(
        {
          "https://e.example/seconds" => { "event_timestamp" => 1_600_000_000 },
          "https://e.example/millis" => { "event_timestamp" => 1_600_000_000_500 },
          "https://e.example/string" => { "event_timestamp" => "1600000000" },
          "https://e.example/none" => {}
        }
      )
    )

    assert_equal Time.at(1_600_000_000).utc, ctx.event_timestamp("https://e.example/seconds")
    assert_equal Time.at(1_600_000_000).utc, ctx.event_timestamp("https://e.example/millis")
    assert_predicate ctx.event_timestamp("https://e.example/seconds"), :utc?
    issued_at = Time.at(1_700_000_000).utc

    assert_equal issued_at, ctx.event_timestamp("https://e.example/string")
    assert_equal issued_at, ctx.event_timestamp("https://e.example/none")
    assert_equal issued_at, ctx.event_timestamp("https://e.example/absent")
  end

  # Handlers

  # There is no async in Ruby: an object with a handle method.
  def test_an_object_with_an_async_handle_method_is_a_handler_as_it_is
    handler = Recording.new

    assert_same handler, EasySsf.as_handler(handler)
    assert_equal "EventTest::Recording", EasySsf.handler_name(handler)
  end

  # Changed: there is no async callable, a Proc is called on the calling thread; the name of a
  # Proc is the place it was written at, that of a Method its owner and name.
  def test_an_async_callable_is_awaited
    seen = []
    handler = EasySsf.as_handler(->(context) { seen << context.event_token.jti })

    assert_instance_of EasySsf::HandlerFunc, handler
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))

    assert_equal ["1"], seen
    assert_match(/\AProc\(test_event\.rb:\d+\)\z/, EasySsf.handler_name(handler))

    handler = EasySsf.as_handler(method(:on_event))
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))

    assert_equal ["1"], @on_event_seen
    assert EasySsf.handler_name(handler).end_with?("on_event")
    assert_equal "revoke", EasySsf.handler_name(EasySsf::HandlerFunc.new(-> {}, name: "revoke"))
  end

  # Ruby only, in place of test_a_sync_callable_runs_in_a_worker_thread.
  def test_a_callable_runs_on_the_calling_thread
    threads = []
    EasySsf.as_handler(->(_context) { threads << Thread.current }).handle(context(set_with({ SESSION_REVOKED => {} })))

    assert_equal [Thread.current], threads
  end

  # Changed: there is no loop, an object that responds to call is called on the calling thread.
  def test_an_async_callable_object_is_awaited_on_the_loop
    callable = RecordingCallable.new
    handler = EasySsf.as_handler(callable)
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))

    assert_equal [Thread.current], callable.threads
    assert_equal "EventTest::RecordingCallable", EasySsf.handler_name(handler)
  end

  def test_an_exception_of_a_callable_propagates
    failing = ->(_context) { raise "boom" }

    error = assert_raises(RuntimeError) do
      EasySsf.as_handler(failing).handle(context(set_with({ SESSION_REVOKED => {} })))
    end
    assert_equal "boom", error.message
  end

  def test_something_that_is_not_a_handler_is_refused
    assert_raises(ArgumentError) { EasySsf.as_handler("not a handler") }
    assert_raises(ArgumentError) { EasySsf.as_handler(nil) }
    assert_raises(ArgumentError) { EasySsf::HandlerFunc.new("not a callable") }
  end

  def test_for_event_filters_by_event_type
    recording = Recording.new
    handler = EasySsf.for_event("CaepSessionRevoked", recording)
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))
    handler.handle(context(set_with({ EasySsf::EventTypes::CAEP_CREDENTIAL_CHANGE => {} })))
    handler.handle(context(set_with({ "https://events.acme.example/login" => {} })))

    assert_equal [[SESSION_REVOKED]], recording.seen.map(&:event_types)
    assert_equal "for_event(CaepSessionRevoked, EventTest::Recording)", EasySsf.handler_name(handler)
    assert_same handler, EasySsf.as_handler(handler)
  end

  def test_for_event_accepts_a_uri_and_a_callable
    seen = []
    handler = EasySsf.for_event("https://events.acme.example/login", ->(ctx) { seen << ctx.event_token.jti })
    handler.handle(context(set_with({ "https://events.acme.example/login" => {} })))
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))

    assert_equal ["1"], seen
  end

  # Ruby only: the handler of for_event may be the block.
  def test_for_event_accepts_a_block
    seen = []
    handler = EasySsf.for_event(:CaepSessionRevoked) { |ctx| seen << ctx.event_token.jti }
    handler.handle(context(set_with({ SESSION_REVOKED => {} })))
    handler.handle(context(set_with({ "https://events.acme.example/login" => {} })))

    assert_equal ["1"], seen
    assert_raises(ArgumentError) { EasySsf.for_event("CaepSessionRevoked") }
    assert_raises(ArgumentError) { EasySsf.for_event("CaepSessionRevoked", -> {}) { |ctx| ctx } }
  end

  # Ruby only: a handler that includes the module or was made by the library is a callable too.
  def test_a_handler_is_a_callable
    seen = []
    handler = EasySsf.as_handler(->(ctx) { seen << ctx.event_token.jti })
    handler.call(context(set_with({ SESSION_REVOKED => {} })))
    [context(set_with({ SESSION_REVOKED => {} }))].each(&handler)

    assert_equal %w[1 1], seen
    assert_raises(NotImplementedError) { Class.new { include EasySsf::Handler }.new.handle(nil) }
  end

  # Errors

  def test_system_clock_is_utc
    assert_predicate EasySsf::SYSTEM_CLOCK.call, :utc?
  end

  def test_rejected_error_carries_the_code
    error = EasySsf::RejectedError.new(EasySsf::ErrorCode::INVALID_KEY, "the key is unknown")

    assert_equal "invalid_key", error.code
    assert_equal "the key is unknown", error.description
    assert_equal "the key is unknown (invalid_key)", error.message
    assert_kind_of EasySsf::Error, error
  end

  def test_rejection_of_finds_the_rejection_in_the_chain
    rejected = EasySsf::RejectedError.new(EasySsf::ErrorCode::INVALID_AUDIENCE, "not for us")

    assert_same rejected, EasySsf::RejectedError.of(rejected)
    assert_nil EasySsf::RejectedError.of(nil)
    assert_nil EasySsf::RejectedError.of(EasySsf::TransmitterUnavailableError.new("down"))

    wrapper = assert_raises(RuntimeError) do
      raise rejected
    rescue EasySsf::RejectedError
      raise "wrapped"
    end
    assert_same rejected, EasySsf::RejectedError.of(wrapper)
    assert_same rejected, EasySsf::RejectedError.of(EasySsf::HandlingError.new("h", rejected))
  end

  def test_transmitter_unavailable_error_names_the_cause
    cause = IOError.new("refused")
    error = EasySsf::TransmitterUnavailableError.new("could not fetch the keys", cause: cause)

    # text of somebody else, an HTTP client for instance, is named by its type and not quoted
    assert_equal "could not fetch the keys: IOError", error.message
    assert_same cause, error.cause
    assert_equal "could not fetch the keys",
                 EasySsf::TransmitterUnavailableError.new("could not fetch the keys").message
    assert_same error, EasySsf::TransmitterUnavailableError.of(EasySsf::StoreError.new(error))
    assert_nil EasySsf::TransmitterUnavailableError.of(EasySsf::RejectedError.new("invalid_request", "x"))
  end

  def test_in_progress_error
    assert_equal "the SET is being handled by another instance", EasySsf::InProgressError.new.message
  end

  def test_handling_error_names_the_handler_and_the_cause
    cause = RuntimeError.new("boom")
    error = EasySsf::HandlingError.new("Recording", cause, 2)

    assert_equal "Recording", error.handler
    assert_same cause, error.cause
    assert_equal 2, error.failed
    # by its type: what a handler raises may quote what it called
    assert_equal "2 handler(s) failed for the SET, the first (Recording) with: RuntimeError", error.message
    assert_equal 1, EasySsf::HandlingError.new("h", cause).failed
  end

  def test_store_error_wraps_the_cause
    cause = IOError.new("disk full")
    error = EasySsf::StoreError.new(cause)

    assert_same cause, error.cause
    assert_equal "the dedup store failed: IOError", error.message
  end

  def test_configuration_error_lists_the_failures
    error = EasySsf::ConfigurationError.new(["transmitter-issuer: must be set", "poll.interval: must be positive"])

    assert_equal ["transmitter-issuer: must be set", "poll.interval: must be positive"], error.failures
    assert_equal "the SSF receiver configuration is invalid:\n  " \
                 "transmitter-issuer: must be set\n  poll.interval: must be positive",
                 error.message
  end

  # SsfEventContextTests: the issuers a transmitter is responsible for

  def test_transmitter_is_responsible_for_its_own_issuer_and_those_it_was_given
    idp = "https://idp.example"
    token = EasySsf::EventToken.from_claims(
      { "jti" => "1", "iss" => "https://t.example", "iat" => 1, "events" => { "e" => {} } }
    )

    refute_nil token
    own = EasySsf::EventContext.new(token, EasySsf::DeliveryMethod::PUSH)

    assert_equal ["https://t.example"], own.subject_issuers
    given = EasySsf::EventContext.new(token, EasySsf::DeliveryMethod::PUSH,
                                      [idp, " ", "", nil, "https://t.example", idp])

    assert_equal ["https://t.example", idp], given.subject_issuers
    assert_predicate given.subject_issuers, :frozen?
    assert given.subject_issuer?(idp)
    refute own.subject_issuer?(idp)
    refute own.subject_issuer?("")
    refute own.subject_issuer?(nil)
  end

  VENDOR = "https://schemas.example.org/event-type/widget-replaced"
  EventTypes = EasySsf::EventTypes

  def test_events_are_of_the_type_of_their_family
    c = context(
      set_with(
        { EventTypes::CAEP_SESSION_REVOKED => { "initiating_entity" => "admin" },
          EventTypes::RISC_ACCOUNT_DISABLED => { "reason" => "hijacking" },
          EventTypes::SSF_STREAM_VERIFICATION => { "state" => "abc" },
          VENDOR => { "widget" => "w-1", "initiating_entity" => "robot" } }
      )
    )
    events = c.events

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::RISC_ACCOUNT_DISABLED,
                  EventTypes::SSF_STREAM_VERIFICATION, VENDOR], events.map(&:event_type)
    assert_kind_of EasySsf::Caep::Event, events[0]
    assert_kind_of EasySsf::Risc::Event, events[1]
    assert_kind_of EasySsf::StreamEvent, events[2]
    # an event type without a model is still an event
    assert_kind_of EasySsf::GenericEvent, events[3]
    assert_equal "w-1", events[3].payload["widget"]
    assert(events.all?(EasySsf::Event))
    # what all have in common; no alias is nil here, "" in Python
    assert_equal ["CaepSessionRevoked", "RiscAccountDisabled", "SsfStreamVerification", nil], events.map(&:alias_name)
    assert_same EasySsf::InitiatingEntity::ADMIN, events[0].initiator
    assert_nil events[1].initiator
    assert_nil events[3].initiator, "a transmitter may send what CAEP does not define"

    session_revoked = c.events(EasySsf::Caep::Event)

    assert_equal ["admin"], session_revoked.map(&:initiating_entity)
    verification = c.events(EasySsf::StreamEvent)

    assert_equal 1, verification.length
    assert_predicate verification.first, :verification?
    assert_equal "abc", verification.first.state
    assert_equal 1, c.events(EasySsf::GenericEvent).length
    assert_equal 4, c.events(EasySsf::Event).length
    assert_empty context(set_with({ VENDOR => {} })).events(EasySsf::Caep::Event)
  end

  def test_stream_events_are_made_and_read
    assert_equal({ "state" => "s" }, EasySsf::StreamEvent.verification("s").payload)
    assert_empty EasySsf::StreamEvent.verification.payload
    updated = EasySsf::StreamEvent.updated("paused", "maintenance")

    assert_predicate updated, :updated?
    assert_equal %w[paused maintenance], [updated.status, updated.reason]
    assert_equal({ "status" => "enabled" }, EasySsf::StreamEvent.updated("enabled").payload)
    refused = assert_raises(ArgumentError) { EasySsf::StreamEvent.new(EventTypes::CAEP_SESSION_REVOKED) }

    assert_includes refused.message, "verification or the stream updated"
    assert_equal EventTypes::CAEP_SESSION_REVOKED, EasySsf::GenericEvent.of("CaepSessionRevoked").event_type
    assert_includes assert_raises(ArgumentError) { EasySsf::GenericEvent.new(" ") }.message, "empty"
  end

  def on_caep(event, context)
    (@handled ||= []) << "#{event.alias_name} of #{context.idempotency_key}"
  end

  # Changed: there is no worker thread for a sync function here, every handler is called on the
  # thread that processes the SET.
  def test_typed_handler_is_called_for_every_event_of_its_type_and_for_no_other
    @handled = []
    handler = EasySsf.for_events(EasySsf::Caep::Event, method(:on_caep))
    events = { EventTypes::CAEP_SESSION_REVOKED => {}, EventTypes::CAEP_CREDENTIAL_CHANGE => {},
               EventTypes::RISC_ACCOUNT_DISABLED => {} }
    handler.handle(context(set_with(events)))

    assert_equal ["CaepSessionRevoked of https://t.example::1", "CaepCredentialChange of https://t.example::1"],
                 @handled
    @handled.clear
    handler.handle(context(set_with({ EventTypes::RISC_ACCOUNT_DISABLED => {} })))

    assert_empty @handled
    assert_includes EasySsf.handler_name(handler), "Caep::Event"
    assert_includes EasySsf.handler_name(handler), "on_caep"

    # a block is a handler as well
    seen = []
    EasySsf.for_events(EasySsf::Risc::Event) { |event, _| seen << event.event_type }.handle(context(set_with(events)))

    assert_equal [EventTypes::RISC_ACCOUNT_DISABLED], seen
  end

  # An event class of the application.
  OrderShipped = Class.new

  def test_typed_handler_for_events_the_receiver_does_not_make_is_refused
    nothing = ->(_event, _context) {}
    [OrderShipped, String, EasySsf::EventContext, "Caep::Event"].each do |kind|
      refused = assert_raises(ArgumentError, kind.inspect) { EasySsf.for_events(kind, nothing) }

      assert_includes refused.message, "makes no events of the type"
    end
    # the classes the receiver makes, what they inherit, and the module for all of them
    [EasySsf::Caep::Event, EasySsf::Risc::Event, EasySsf::Scim::Event, EasySsf::StreamEvent, EasySsf::GenericEvent,
     EasySsf::Event, Object].each do |kind|
      refute_nil EasySsf.for_events(kind, nothing)
    end
  end
end
