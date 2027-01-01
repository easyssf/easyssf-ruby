# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"

# +SsfEventActionHandlerTests+ of the Java library, and the actions of the receiver:
# +tests/test_action.py+ of the Python port.
class ActionTest < Minitest::Test
  include EasySsf

  IDP = "https://idp.example"

  def context(events, sub_id = nil)
    claims = { "jti" => "jti-1", "iss" => IDP, "iat" => 1_700_000_000, "events" => events }
    claims["sub_id"] = sub_id unless sub_id.nil?
    EventContext.new(EventToken.from_claims(claims), DeliveryMethod::PUSH)
  end

  def test_key_that_is_no_event_type_is_refused_and_named
    refused = assert_raises(UnknownEventTypeError) { EasySsf.resolve_action_names({ "CaepSessionRevokd" => "ignore" }) }

    assert_includes refused.message, "CaepSessionRevokd"
    assert_equal "CaepSessionRevokd", refused.event_type
    assert_equal "ignore", refused.action
  end

  def test_event_types_are_by_uri_and_actions_in_lower_case_with_hyphens
    configured = {
      "CaepSessionRevoked" => " LOGOUT_USER ", EventTypes::CAEP_CREDENTIAL_CHANGE => "Lock-Account",
      "RiscAccountDisabled" => " ", "RiscAccountEnabled" => ""
    }

    assert_equal [[EventTypes::CAEP_SESSION_REVOKED, "logout-user"],
                  [EventTypes::CAEP_CREDENTIAL_CHANGE, "lock-account"]],
                 EasySsf.resolve_action_names(configured).to_a
  end

  def test_entry_in_another_case_goes_before_the_one_that_writes_the_alias_as_it_is
    # as an environment variable has it, next to a default
    configured = { "caepsessionrevoked" => "ignore", "CaepSessionRevoked" => "terminate-session" }

    assert_equal({ EventTypes::CAEP_SESSION_REVOKED => "ignore" }, EasySsf.resolve_action_names(configured))
    # and the later one of two that are written alike
    uri_and_alias = { "CaepSessionRevoked" => "terminate-session", EventTypes::CAEP_SESSION_REVOKED => "log" }

    assert_equal({ EventTypes::CAEP_SESSION_REVOKED => "log" }, EasySsf.resolve_action_names(uri_and_alias))
  end

  def test_event_type_keeps_the_place_of_its_first_entry_whichever_entry_says_what_it_does
    configured = {
      "caepsessionrevoked" => "ignore", "RiscAccountDisabled" => "logout-user", "urn:example:custom" => "log",
      "CaepSessionRevoked" => "terminate-session"
    }

    assert_equal [[EventTypes::CAEP_SESSION_REVOKED, "ignore"], [EventTypes::RISC_ACCOUNT_DISABLED, "logout-user"],
                  ["urn:example:custom", "log"]], EasySsf.resolve_action_names(configured).to_a
    # and where the entry in another case comes later, as with a default before it
    default_first = {
      "CaepSessionRevoked" => "terminate-session", "RiscAccountDisabled" => "logout-user",
      "caepsessionrevoked" => "ignore"
    }

    assert_equal [[EventTypes::CAEP_SESSION_REVOKED, "ignore"], [EventTypes::RISC_ACCOUNT_DISABLED, "logout-user"]],
                 EasySsf.resolve_action_names(default_first).to_a
  end

  # An action of an application.
  class Recording
    include EasySsf::EventAction

    attr_reader :name, :applied

    def initialize(name)
      @name = name
      @applied = []
    end

    def apply(event, _context)
      @applied << event.alias_name
    end
  end

  def test_applies_to_every_event_the_action_its_type_is_mapped_to_and_leaves_the_others
    lock = Recording.new("lock-account")
    notify = Recording.new("notify")
    handler = EventActionHandler.new({ "CaepCredentialChange" => lock, EventTypes::RISC_ACCOUNT_DISABLED => notify })
    handler.handle(
      context({ EventTypes::CAEP_SESSION_REVOKED => {}, EventTypes::RISC_ACCOUNT_DISABLED => {},
                EventTypes::CAEP_CREDENTIAL_CHANGE => {} })
    )

    assert_equal ["CaepCredentialChange"], lock.applied
    assert_equal ["RiscAccountDisabled"], notify.applied
    assert_equal "EventActionHandler(lock-account, notify)", EasySsf.handler_name(handler)
    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE, EventTypes::RISC_ACCOUNT_DISABLED].sort, handler.actions.keys.sort
  end

  # An action that fails.
  class Failing
    def name
      "fail"
    end

    def apply(_event, _context)
      raise "the action is down"
    end
  end

  def test_failure_of_an_action_is_the_failure_of_the_handler
    handler = EventActionHandler.new({ "CaepSessionRevoked" => Failing.new })
    failed = assert_raises(RuntimeError) { handler.handle(context({ EventTypes::CAEP_SESSION_REVOKED => {} })) }

    assert_includes failed.message, "down"
  end

  def messages(log)
    log.string.lines.map { |line| line.split(" -- : ", 2).last.strip }
  end

  def test_logging_action_logs_the_event_with_its_subject
    log = StringIO.new
    action = LoggingEventAction.new(logger: Logger.new(log))

    assert_equal EventAction::LOG, action.name
    handler = EventActionHandler.new({ "CaepSessionRevoked" => action })
    alice = Subjects.iss_sub(IDP, "alice")
    handler.handle(context({ EventTypes::CAEP_SESSION_REVOKED => {} },
                           Subjects.complex_subject(user: alice, session: Subjects.opaque("s1"))))
    handler.handle(context({ EventTypes::CAEP_SESSION_REVOKED => {} }, alice))
    handler.handle(context({ EventTypes::CAEP_SESSION_REVOKED => {} }))
    # the attributes of Python's log record follow the message here
    attributes = " event=CaepSessionRevoked jti=jti-1 transmitter=#{IDP}"

    assert_equal [
      "CaepSessionRevoked event of SET jti-1 about session s1: logged by the action 'log'#{attributes}",
      "CaepSessionRevoked event of SET jti-1 about user alice: logged by the action 'log'#{attributes}",
      "CaepSessionRevoked event of SET jti-1 about no subject: logged by the action 'log'#{attributes}"
    ], messages(log)
  end

  # Leaves the identifier of a subject out of the log.
  class Discreet < EasySsf::LoggingEventAction
    def describe(_subject)
      "somebody"
    end
  end

  def test_subclass_says_what_is_logged_of_a_subject
    log = StringIO.new
    c = context({ EventTypes::CAEP_SESSION_REVOKED => {} }, Subjects.iss_sub(IDP, "alice"))
    Discreet.new(logger: Logger.new(log)).apply(c.events.first, c)

    assert_includes log.string, "about somebody"
    refute_includes log.string, "alice"
  end
end
