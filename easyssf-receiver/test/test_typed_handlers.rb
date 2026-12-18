# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# SsfCaepEventHandlerTests, SsfRiscEventHandlerTests and SsfScimEventHandlerTests of the Java
# library: tests/test_typed_handlers.py of the Python port, receiver/typed_handlers_test.go of
# the Go port.
#
# Changed, because it tests what only Python has (async versus sync overrides):
# test_sync_caep_override_is_called_on_the_loop is test_caep_override_is_called_on_the_calling_thread.
# Added: test_typed_handlers_need_not_subclass, since the methods are dispatched by duck type.
class TypedHandlersTest < Minitest::Test
  IDP = "https://idp.example"
  EventTypes = EasySsf::EventTypes
  Subjects = EasySsf::Subjects
  TestTransmitter = EasySsf::Testing::TestTransmitter

  # Records what a handler was called with, in order.
  class Calls
    def initialize
      @calls = []
    end

    def record(what)
      @calls << what
    end

    def take
      taken = @calls
      @calls = []
      taken
    end
  end

  # CAEP: every method is overridden.
  class CaepRecorder < EasySsf::CaepHandler
    def initialize(calls)
      super()
      @calls = calls
    end

    def on_session_revoked(event, context)
      @calls.record("session_revoked:#{context.subject.sub}:#{event.initiating_entity}")
    end

    def on_token_claims_change(_event, _context)
      @calls.record("token_claims_change")
    end

    def on_credential_change(_event, _context)
      @calls.record("credential_change")
    end

    def on_assurance_level_change(_event, _context)
      @calls.record("assurance_level_change")
    end

    def on_device_compliance_change(_event, _context)
      @calls.record("device_compliance_change")
    end

    def on_session_established(_event, _context)
      @calls.record("session_established")
    end

    def on_session_presented(_event, _context)
      @calls.record("session_presented")
    end

    def on_risk_level_change(_event, _context)
      @calls.record("risk_level_change")
    end

    def on_other_caep_event(event, _context)
      @calls.record("other:#{event.event_type}")
    end
  end

  # A CAEP handler whose method fails.
  class FailingCaep < EasySsf::CaepHandler
    def on_session_revoked(_event, _context)
      raise "boom"
    end
  end

  # A CAEP handler that records the thread it was called on.
  class ThreadRecorder < EasySsf::CaepHandler
    def initialize(threads)
      super()
      @threads = threads
    end

    def on_session_revoked(_event, _context)
      @threads << Thread.current
    end
  end

  # RISC: the event handler dispatches itself.
  class RiscRecorder < EasySsf::RiscHandler
    include EasySsf::RiscEventHandler

    def initialize(calls)
      super()
      @calls = calls
    end

    def on_risc_event(event, context)
      @calls.record(event.kind.value)
      EasySsf.dispatch_risc_event(self, event, context)
    end

    def on_account_disabled(event, _context)
      @calls.record("disabled:#{event.reason}")
    end

    def on_account_purged(_event, _context)
      @calls.record("purged")
    end
  end

  # A RISC handler for the events this version does not know.
  class Other < EasySsf::RiscHandler
    def initialize(calls)
      super()
      @calls = calls
    end

    def on_other_risc_event(event, _context)
      @calls.record("other:#{event.event_type}")
    end
  end

  # SCIM: every event goes through on_scim_event.
  class ScimRecorder < EasySsf::ScimHandler
    def initialize(calls)
      super()
      @calls = calls
    end

    def on_scim_event(event, context)
      @calls.record("#{event.operation.value}:#{event.subject&.id}")
      on_create(event, context) if event.operation.equal?(EasySsf::Scim::Operation::CREATE)
    end

    def on_create(event, _context)
      @calls.record("create:full=#{event.full?}")
    end
  end

  # A SCIM handler without on_scim_event.
  class ByOperation < EasySsf::ScimHandler
    def initialize(calls)
      super()
      @calls = calls
    end

    def on_delete(_event, _context)
      @calls.record("delete")
    end

    def on_deactivate(_event, _context)
      @calls.record("deactivate")
    end
  end

  # A handler that subclasses nothing and reacts to one kind of each family.
  class Plain
    def initialize(calls)
      @calls = calls
    end

    def on_session_revoked(_event, _context)
      @calls.record("session_revoked")
    end

    def on_account_purged(_event, _context)
      @calls.record("purged")
    end

    def on_delete(_event, _context)
      @calls.record("delete")
    end
  end

  def context(claims)
    token = EasySsf::EventToken.from_claims(claims)

    refute_nil token
    EasySsf::EventContext.new(token, EasySsf::DeliveryMethod::PUSH)
  end

  def context_with(events)
    context(
      {
        "jti" => "1", "iss" => "https://t.example", "iat" => 1, "sub_id" => Subjects.iss_sub(IDP, "alice"),
        "events" => events
      }
    )
  end

  def snake(name)
    name.gsub(/(?<!^)(?=[A-Z])/, "_").downcase
  end

  # CAEP

  def test_caep_dispatches_every_kind_to_its_method
    calls = Calls.new
    handler = EasySsf.caep_handler(CaepRecorder.new(calls))
    EasySsf::Caep::KNOWN.each do |kind, event_type|
      handler.handle(context_with({ event_type => { "initiating_entity" => "admin" } }))
      expected = snake(kind.value)
      expected = "session_revoked:alice:admin" if kind.equal?(EasySsf::Caep::Kind::SESSION_REVOKED)

      assert_equal [expected], calls.take
    end
    handler.handle(context_with({ "https://schemas.openid.net/secevent/caep/event-type/future" => {} }))

    assert_equal ["other:https://schemas.openid.net/secevent/caep/event-type/future"], calls.take
  end

  def test_handles_all_caep_events_of_a_set_and_ignores_other_sets
    calls = Calls.new
    handler = EasySsf.caep_handler(CaepRecorder.new(calls))
    handler.handle(
      context_with(
        {
          EventTypes::CAEP_CREDENTIAL_CHANGE => {},
          EventTypes::RISC_ACCOUNT_DISABLED => {},
          EventTypes::CAEP_RISK_LEVEL_CHANGE => {}
        }
      )
    )

    assert_equal %w[credential_change risk_level_change], calls.take
    handler.handle(context_with({ EventTypes::RISC_ACCOUNT_DISABLED => {} }))

    assert_empty calls.take
  end

  def test_caep_set_passes_strict_verification_and_reaches_the_handler
    # the SET of the test transmitter, as the processor hands it to the handler after verification
    transmitter = TestTransmitter.new
    calls = Calls.new
    handler = EasySsf.caep_handler(CaepRecorder.new(calls))
    sub_id = Subjects.iss_sub(transmitter.issuer, "alice")
    handler.handle(context(transmitter.set_claims("CaepSessionRevoked", sub_id)))

    assert_equal ["session_revoked:alice:"], calls.take
  end

  def test_caep_handler_that_does_nothing_is_a_noop
    handler = EasySsf.caep_handler(EasySsf::CaepHandler.new)

    assert_nil handler.handle(context_with({ EventTypes::CAEP_SESSION_REVOKED => {} }))
    assert_respond_to handler, :handle
    assert_same handler, EasySsf.as_handler(handler)
    assert_equal "caep_handler(EasySsf::CaepHandler)", EasySsf.handler_name(handler)
  end

  def test_error_of_a_caep_method_propagates
    error = assert_raises(RuntimeError) do
      EasySsf.caep_handler(FailingCaep.new).handle(context_with({ EventTypes::CAEP_SESSION_REVOKED => {} }))
    end

    assert_equal "boom", error.message
  end

  def test_caep_override_is_called_on_the_calling_thread
    threads = []
    recorder = ThreadRecorder.new(threads)
    EasySsf.caep_handler(recorder).handle(context_with({ EventTypes::CAEP_SESSION_REVOKED => {} }))

    assert_equal [Thread.current], threads
    event = EasySsf::Caep::Event.of("CaepSessionRevoked")

    refute_nil event
    EasySsf.dispatch_caep_event(recorder, event, context_with({ EventTypes::CAEP_SESSION_REVOKED => {} }))

    assert_equal [Thread.current, Thread.current], threads
  end

  # RISC

  def test_risc_dispatches_every_kind_to_its_method
    calls = Calls.new
    handler = EasySsf.risc_handler(RiscRecorder.new(calls))
    handler.handle(context_with({ EventTypes::RISC_ACCOUNT_DISABLED => { "reason" => "hijacking" } }))

    assert_equal ["AccountDisabled", "disabled:hijacking"], calls.take
    EasySsf::Risc::KNOWN.each do |kind, event_type|
      handler.handle(context_with({ event_type => {} }))

      assert_equal kind.value, calls.take[0]
    end
  end

  def test_handles_all_risc_events_of_a_set_and_ignores_other_sets
    calls = Calls.new
    handler = EasySsf.risc_handler(RiscRecorder.new(calls))
    handler.handle(
      context_with(
        {
          EventTypes::CAEP_SESSION_REVOKED => {},
          EventTypes::RISC_ACCOUNT_PURGED => {},
          EventTypes::RISC_OPT_IN => {}
        }
      )
    )

    assert_equal %w[AccountPurged purged OptIn], calls.take
  end

  def test_risc_set_passes_strict_verification_and_reaches_the_handler
    transmitter = TestTransmitter.new
    calls = Calls.new
    handler = EasySsf.risc_handler(RiscRecorder.new(calls))
    sub_id = Subjects.iss_sub(transmitter.issuer, "alice")
    handler.handle(context(transmitter.set_claims("RiscAccountPurged", sub_id)))

    assert_equal %w[AccountPurged purged], calls.take
  end

  def test_unknown_risc_event_reaches_on_other_risc_event
    calls = Calls.new
    future = "https://schemas.openid.net/secevent/risc/event-type/future"
    EasySsf.risc_handler(Other.new(calls)).handle(context_with({ future => {} }))

    assert_equal ["other:#{future}"], calls.take
    assert_equal "risc_handler(TypedHandlersTest::Other)", EasySsf.handler_name(EasySsf.risc_handler(Other.new(calls)))
  end

  # SCIM

  def test_scim_dispatches_every_operation_to_its_method
    calls = Calls.new
    handler = EasySsf.scim_handler(ScimRecorder.new(calls))
    EasySsf::Scim::KNOWN.each do |operation, event_type|
      claims = {
        "jti" => "1",
        "iss" => "i",
        "iat" => 1,
        "sub_id" => Subjects.scim("/Users/42"),
        "events" => { event_type => { "data" => {} } }
      }
      handler.handle(context(claims))
      taken = calls.take

      assert_equal "#{operation.value}:42", taken[0], event_type
      next unless operation.equal?(EasySsf::Scim::Operation::CREATE)

      assert_equal "create:full=#{event_type.end_with?(":full")}", taken[1]
    end
  end

  def test_handles_all_scim_events_of_a_set_and_ignores_other_sets
    calls = Calls.new
    handler = EasySsf.scim_handler(ScimRecorder.new(calls))
    handler.handle(
      context_with(
        {
          EventTypes::SCIM_PROV_DELETE => {},
          EventTypes::CAEP_SESSION_REVOKED => {},
          EventTypes::SCIM_FEED_REMOVE => {}
        }
      )
    )

    # the SET's subject is iss_sub, so the events have no SCIM subject; sorted by URI
    assert_equal ["FeedRemove:", "Delete:"], calls.take
    handler.handle(context_with({ EventTypes::CAEP_SESSION_REVOKED => {} }))

    assert_empty calls.take
  end

  def test_scim_set_passes_strict_verification_and_reaches_the_handler
    transmitter = TestTransmitter.new
    calls = Calls.new
    handler = EasySsf.scim_handler(ScimRecorder.new(calls))
    claims = transmitter.set_claims_with_payload(
      "ScimProvCreateFull", Subjects.scim("/Users/42"), { "data" => { "userName" => "alice" } }
    )
    handler.handle(context(claims))

    assert_equal ["Create:42", "create:full=true"], calls.take
  end

  def test_scim_methods_are_dispatched_by_operation_without_an_event_handler
    calls = Calls.new
    handler = EasySsf.scim_handler(ByOperation.new(calls))
    handler.handle(context_with({ EventTypes::SCIM_PROV_DEACTIVATE => {}, EventTypes::SCIM_PROV_DELETE => {} }))

    assert_equal %w[deactivate delete], calls.take
    assert_equal "scim_handler(TypedHandlersTest::ByOperation)", EasySsf.handler_name(handler)
  end

  # Ruby only

  def test_typed_handlers_need_not_subclass
    calls = Calls.new
    plain = Plain.new(calls)
    events = {
      EventTypes::CAEP_SESSION_REVOKED => {},
      EventTypes::CAEP_CREDENTIAL_CHANGE => {},
      EventTypes::RISC_ACCOUNT_PURGED => {},
      EventTypes::RISC_OPT_IN => {},
      EventTypes::SCIM_PROV_DELETE => {},
      EventTypes::SCIM_PROV_PUT_FULL => {}
    }
    [EasySsf.caep_handler(plain), EasySsf.risc_handler(plain), EasySsf.scim_handler(plain)].each do |handler|
      handler.handle(context_with(events))
    end

    assert_equal %w[session_revoked purged delete], calls.take
  end
end
