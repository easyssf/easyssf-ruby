# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# SsfSessionTerminationEventHandlerTests and SsfSubjectClaimsMatcherTests of the Java library:
# tests/test_session.py of the Python port, receiver/session_test.go of the Go port.
#
# Changed, because they test what only Python has (async versus sync callables):
# test_sync_terminator_runs_in_a_worker_thread is test_callable_terminator_runs_on_the_calling_thread
# (there is no event loop to keep free), and test_async_terminator_is_awaited_on_the_loop is
# test_as_session_terminator_takes_a_terminator_or_a_callable, the rest of that test.
class SessionTest < Minitest::Test
  IDP = "https://idp.example"
  Subjects = EasySsf::Subjects
  TestTransmitter = EasySsf::Testing::TestTransmitter
  SessionTerminationHandler = EasySsf::SessionTerminationHandler

  # The claims of logged-in users that a terminator ends when the subject matches.
  class Sessions
    include EasySsf::SessionTerminator

    attr_accessor :logged_in, :terminated

    def initialize(logged_in = [])
      @logged_in = logged_in
      @terminated = []
    end

    def terminate_sessions(subject, issuers)
      @terminated << subject
      before = @logged_in.size
      @logged_in = @logged_in.reject { |claims| EasySsf.subject_matches_within?(subject, claims, issuers: issuers) }
      before - @logged_in.size
    end
  end

  # A terminator whose session store is down.
  class Failing
    def terminate_sessions(_subject, _issuers)
      raise "store down"
    end
  end

  def claims(iss, sub, sid)
    { "iss" => iss, "sub" => sub, "sid" => sid }.compact
  end

  def subject(identifier)
    EasySsf::Subject.from_claims(identifier)
  end

  def user_and_session(user, session)
    Subjects.complex_subject(user: user, session: session)
  end

  def context(set_claims)
    token = EasySsf::EventToken.from_claims(set_claims)

    refute_nil token
    # the test transmitter is an SSF service next to the identity provider that issues the
    # tokens: it is given the issuer of that
    EasySsf::EventContext.new(token, EasySsf::DeliveryMethod::PUSH, [IDP])
  end

  def login_and_handle(transmitter, sessions, event_type, sub_id)
    sessions.terminated = []
    sessions.logged_in = [claims(IDP, "alice", "s1"), claims(IDP, "alice", "s2"), claims(IDP, "bob", "s3")]
    handler = SessionTerminationHandler.new(sessions)
    handler.handle(context(transmitter.set_claims(event_type, sub_id)))
    3 - sessions.logged_in.size
  end

  def matches?(subject, claims)
    EasySsf.subject_matches?(subject, claims)
  end

  def test_session_event_terminates_the_session_named
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    terminated = login_and_handle(
      transmitter, sessions, "CaepSessionRevoked",
      user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1"))
    )

    assert_equal 1, terminated
    assert_equal "s1", sessions.terminated[0].session_id
    # naming only the user ends all sessions of the user
    assert_equal 2, login_and_handle(transmitter, sessions, "CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))
  end

  def test_user_event_terminates_all_sessions_of_the_user
    transmitter = TestTransmitter.new
    sessions = Sessions.new

    assert_equal 2, login_and_handle(transmitter, sessions, "CaepCredentialChange", Subjects.iss_sub(IDP, "alice"))
    assert_equal 1, sessions.terminated.length
    assert_nil sessions.terminated[0].session_id
    assert_equal "alice", sessions.terminated[0].sub
  end

  def test_user_event_that_names_a_session_terminates_that_session_and_all_sessions_of_the_user
    # the session by itself: a receiver that does not find the user of the event in it would
    # otherwise leave open the one session the transmitter names
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    terminated = login_and_handle(
      transmitter, sessions, "CaepCredentialChange",
      user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1"))
    )

    assert_equal 2, terminated
    assert_equal 2, sessions.terminated.length
    assert_equal "s1", sessions.terminated[0].session_id
    assert_nil sessions.terminated[1].session_id
    assert_equal "alice", sessions.terminated[1].sub
  end

  def test_user_event_that_names_a_session_and_no_user_terminates_that_session
    # nothing says whose session it is: ending no session would leave open the one the
    # transmitter revoked
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    login_and_handle(transmitter, sessions, "CaepCredentialChange",
                     Subjects.complex_subject(session: Subjects.opaque("s1")))

    assert_equal 1, sessions.terminated.length
    assert_equal "s1", sessions.terminated[0].session_id
    refute_predicate sessions.terminated[0], :has_user?
  end

  def test_event_type_of_both_lists_terminates_the_session_and_the_sessions_of_the_user_once_each
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    both = SessionTerminationHandler.new(sessions, session_event_types: ["CaepSessionRevoked"],
                                                   user_event_types: ["CaepSessionRevoked"])
    # the session, where nothing says whose it is
    both.handle(context(transmitter.set_claims("CaepSessionRevoked",
                                               Subjects.complex_subject(session: Subjects.opaque("s1")))))

    assert_equal ["s1"], sessions.terminated.map(&:session_id)
    # the session and all sessions of the user, as until 0.9.0
    sessions.terminated = []
    both.handle(context(transmitter.set_claims(
                          "CaepSessionRevoked", user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1"))
                        )))

    assert_equal ["s1", nil], sessions.terminated.map(&:session_id)
    assert_equal "alice", sessions.terminated[1].sub
  end

  def test_event_that_is_only_logged_ends_no_session
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    log = StringIO.new
    handler = SessionTerminationHandler.new(sessions, session_event_types: [], user_event_types: [],
                                                      logged_event_types: ["CaepSessionRevoked"],
                                                      logger: Logger.new(log))
    handler.handle(context(transmitter.set_claims("CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))))

    assert_empty sessions.terminated
    assert_includes log.string, "logged"
  end

  # A terminator that can take the login out of a session.
  class Reauthenticating < Sessions
    include EasySsf::SessionReauthenticator

    attr_reader :asked

    def initialize
      super
      @asked = []
    end

    def require_authentication(subject, _issuers)
      @asked << subject
      1
    end
  end

  def reauthenticating(sessions)
    SessionTerminationHandler.new(sessions, session_event_types: [], user_event_types: [],
                                            reauthentication_event_types: ["CaepCredentialChange"],
                                            logger: Logger.new(File::NULL))
  end

  def test_event_that_asks_for_a_new_login_is_not_acted_on_for_a_subject_of_another_issuer
    transmitter = TestTransmitter.new
    sessions = Reauthenticating.new
    reauthenticating(sessions).handle(
      context(transmitter.set_claims("CaepCredentialChange", Subjects.iss_sub("https://other.example", "alice")))
    )

    assert_empty sessions.asked
    assert_empty sessions.terminated
  end

  def test_event_that_asks_for_a_new_login_ends_no_session
    transmitter = TestTransmitter.new
    sessions = Reauthenticating.new
    handler = reauthenticating(sessions)

    assert_equal [EasySsf::EventTypes::CAEP_CREDENTIAL_CHANGE], handler.reauthentication_event_types
    handler.handle(context(transmitter.set_claims("CaepCredentialChange", Subjects.iss_sub(IDP, "alice"))))

    assert_equal 1, sessions.asked.length
    assert_empty sessions.terminated
  end

  def test_terminator_that_cannot_take_the_login_out_of_a_session_ends_it
    transmitter = TestTransmitter.new
    sessions = Sessions.new
    reauthenticating(sessions).handle(
      context(transmitter.set_claims("CaepCredentialChange", Subjects.iss_sub(IDP, "alice")))
    )

    # nobody stays logged in who should not
    assert_equal 1, sessions.terminated.length
  end

  def test_scim_deactivate_and_delete_terminate_the_sessions_of_the_resource
    transmitter = TestTransmitter.new
    sessions = Sessions.new([claims(IDP, "ext-alice", "s1")])
    handler = SessionTerminationHandler.new(
      sessions, session_event_types: ["CaepSessionRevoked"], user_event_types: %w[ScimProvDeactivate ScimProvDelete]
    )
    sub_id = Subjects.scim("/Users/42", external_id: "ext-alice")
    handler.handle(context(transmitter.set_claims("ScimProvDeactivate", sub_id)))

    assert_empty sessions.logged_in
  end

  def test_event_without_subject_terminates_nothing
    transmitter = TestTransmitter.new
    sessions = Sessions.new([claims(IDP, "alice", "s1")])
    log = StringIO.new
    handler = SessionTerminationHandler.new(sessions, logger: Logger.new(log))
    # a subject without a format resolves to nothing
    handler.handle(context(transmitter.set_claims("CaepSessionRevoked", { "sub" => "alice" })))

    assert_empty sessions.terminated
    assert_equal 1, sessions.logged_in.size
    assert_includes log.string, "no sessions were terminated"
  end

  def test_handler_is_a_handler_with_resolved_event_types
    handler = SessionTerminationHandler.new(Sessions.new)

    assert_respond_to handler, :handle
    assert_same handler, EasySsf.as_handler(handler)
    assert_equal ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"], handler.session_event_types
    assert_equal ["https://schemas.openid.net/secevent/caep/event-type/credential-change"], handler.user_event_types
    none = SessionTerminationHandler.new(Sessions.new, session_event_types: [], user_event_types: [])

    assert_empty none.session_event_types
    assert_empty none.user_event_types
  end

  def test_error_of_the_terminator_propagates
    handler = SessionTerminationHandler.new(Failing.new)
    transmitter = TestTransmitter.new
    error = assert_raises(RuntimeError) do
      handler.handle(context(transmitter.set_claims("CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))))
    end

    assert_equal "store down", error.message
  end

  # SessionTerminatorFunc

  def test_callable_terminator_runs_on_the_calling_thread
    seen = []
    terminate = lambda do |subject, issuers|
      assert_equal [IDP], issuers
      seen << [Thread.current, subject]
      7
    end
    terminator = EasySsf.as_session_terminator(terminate)

    assert_instance_of EasySsf::SessionTerminatorFunc, terminator
    assert_respond_to terminator, :terminate_sessions
    assert_equal 7, terminator.terminate_sessions(subject(Subjects.opaque("s1")), [IDP])
    assert_same Thread.current, seen[0][0]
    assert_equal "s1", seen[0][1].opaque_id
  end

  def test_as_session_terminator_takes_a_terminator_or_a_callable
    terminator = EasySsf.as_session_terminator(->(_subject, _issuers) { 1 })

    assert_equal 1, terminator.terminate_sessions(subject(Subjects.opaque("s1")), [IDP])
    sessions = Sessions.new

    assert_same sessions, EasySsf.as_session_terminator(sessions)
    assert_raises(ArgumentError) { EasySsf.as_session_terminator(42) }
    # a callable is a terminator for the handler as well
    logged_out = []
    handler = SessionTerminationHandler.new(lambda { |subject, _issuers|
      logged_out << subject.sub
      1
    })
    handler.handle(context(TestTransmitter.new.set_claims("CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))))

    assert_equal ["alice"], logged_out
  end

  # A terminator written for 0.8, which took the subject only.
  class Of08
    def terminate_sessions(_subject)
      0
    end
  end

  # Python refuses with a TypeError; a wrong argument of the programmer is an ArgumentError here.
  # A Proc is refused as well: it would drop the issuers without a word.
  def test_refuses_terminator_that_does_not_take_the_issuers
    # a terminator written for 0.8 took the subject only: it would match subjects without issuer
    # across issuers, so it is refused when the receiver is built, not when the first event arrives
    of_zero_eight = ->(_subject) { 0 }

    assert_match(/issuers/, assert_raises(ArgumentError) { EasySsf.as_session_terminator(of_zero_eight) }.message)
    assert_match(/issuers/, assert_raises(ArgumentError) { SessionTerminationHandler.new(of_zero_eight) }.message)
    assert_match(/issuers/, assert_raises(ArgumentError) do
      SessionTerminationHandler.new(proc { |_subject|
        0
      })
    end.message)
    assert_match(/issuers/, assert_raises(ArgumentError) { SessionTerminationHandler.new(Of08.new) }.message)
    # what takes both is taken: a Proc, a Method, optional and rest arguments
    [proc { |_subject, _issuers| 0 }, ->(_subject, _issuers = nil) { 0 }, ->(*_arguments) { 0 },
     Sessions.new.method(:terminate_sessions)].each do |terminator|
      assert_instance_of EasySsf::SessionTerminatorFunc, EasySsf.as_session_terminator(terminator)
    end
  end

  def test_describe_subject
    session = subject(user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1")))

    assert_equal "session s1", EasySsf.describe_subject(session)
    assert_equal "user alice", EasySsf.describe_subject(subject(Subjects.iss_sub(IDP, "alice")))
    assert_equal "user alice@example.com", EasySsf.describe_subject(subject(Subjects.email("alice@example.com")))
    unknown = subject({ "format" => "employee_id", "employee_id" => "E-1" })

    assert_equal "user employee_id", EasySsf.describe_subject(unknown)
    assert_equal "session or subject xyz", EasySsf.describe_subject(subject(Subjects.opaque("xyz")))
  end

  # SsfSubjectClaimsMatcherTests

  def test_session_subject_matches_that_session_only
    s = subject(user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1")))

    assert matches?(s, claims(IDP, "alice", "s1"))
    refute matches?(s, claims(IDP, "alice", "s2"))
    refute matches?(s, claims(IDP, "alice", nil))
    # the user is not compared when a session is named
    assert matches?(s, claims(IDP, "bob", "s1"))
  end

  def test_session_subject_matches_only_at_the_issuer_of_its_user
    s = subject(user_and_session(Subjects.iss_sub(IDP, "alice"), Subjects.opaque("s1")))

    refute matches?(s, claims("https://other.example", nil, "s1"))
    refute matches?(s, claims(nil, nil, "s1"))
    # a session without an issuer matches any
    assert matches?(subject(user_and_session(nil, Subjects.opaque("s1"))), claims(nil, nil, "s1"))
    # or the issuer of an iss_sub session identifier
    with_issuer = subject(user_and_session(nil, Subjects.iss_sub(IDP, "s1")))

    assert matches?(with_issuer, claims(IDP, nil, "s1"))
    refute matches?(with_issuer, claims("https://other.example", nil, "s1"))
  end

  def test_user_subject_matches_subject_of_that_issuer
    s = subject(Subjects.iss_sub(IDP, "alice"))

    assert matches?(s, claims(IDP, "alice", "s1"))
    assert matches?(s, claims(IDP, "alice", "s2"))
    refute matches?(s, claims(IDP, "bob", nil))
    # iss_sub requires the issuer of the claims
    refute matches?(s, claims(nil, "alice", nil))
    refute matches?(s, claims("", "alice", ""))
    refute matches?(s, claims("https://other.example", "alice", nil))
  end

  def test_email_subject_matches_ignoring_case
    s = subject(Subjects.email("Alice@Example.com"))

    assert matches?(s, { "email" => "alice@example.com" })
    refute matches?(s, { "email" => "bob@example.com" })
    refute matches?(s, { "sub" => "Alice@Example.com" })
  end

  def test_opaque_subject_matches_session_or_user
    s = subject(Subjects.opaque("xyz"))

    assert matches?(s, { "sid" => "xyz" })
    assert matches?(s, { "sub" => "xyz" })
    refute matches?(s, claims(nil, "abc", "def"))
  end

  def test_name_is_used_when_claims_have_no_subject
    s = subject(Subjects.iss_sub(IDP, "alice"))

    assert EasySsf.subject_matches?(s, claims(IDP, nil, nil), name: "alice")
    refute EasySsf.subject_matches?(s, claims(IDP, nil, nil), name: "bob")
    refute EasySsf.subject_matches?(s, claims(IDP, "bob", nil), name: "alice"), "a sub claim wins over the name"
    refute EasySsf.subject_matches?(s, claims(IDP, nil, nil), name: "")
  end

  def test_phone_number_and_other_formats_match_the_claim_of_the_same_name
    phone = subject(Subjects.phone_number("+15555550123"))

    assert matches?(phone, { "phone_number" => "+15555550123" })
    refute matches?(phone, { "phone_number" => "+15555550124" })
    refute matches?(subject({ "format" => "employee_id", "employee_id" => "E-1" }), { "employee_id" => "E-1" }),
           "an unknown format has no value"
    assert matches?(subject(Subjects.did("did:example:1")), { "did" => "did:example:1" })
  end

  def test_aliases_match_if_any_identifier_does
    s = subject(Subjects.aliases(Subjects.iss_sub(IDP, "alice"), Subjects.email("alice@example.com")))

    assert matches?(s, { "email" => "ALICE@example.com" })
    assert matches?(s, claims(IDP, "alice", nil))
    refute matches?(s, claims(IDP, "bob", nil))
  end

  def test_scim_resource_matches_by_external_id_or_id_against_the_subject
    s = subject(Subjects.scim("/Users/42", external_id: "ext-alice"))

    assert matches?(s, { "sub" => "ext-alice" })
    assert matches?(s, { "sub" => "42" })
    refute matches?(s, { "sub" => "bob" })
    assert EasySsf.subject_matches?(s, {}, name: "42")
  end

  def test_scim_resource_matches_by_user_name_against_the_preferred_username
    s = subject({ "format" => "scim", "uri" => "/Users/42", "userName" => "alice" })

    assert matches?(s, { "preferred_username" => "alice" })
    refute matches?(s, { "preferred_username" => "bob" })
  end

  def test_scim_attribute_claims_are_configurable
    s = subject({ "format" => "scim", "uri" => "/Users/42", "userName" => "alice", "externalId" => "ext" })
    pairs = [%w[userName sub]]

    assert EasySsf.subject_matches_with?(s, { "sub" => "alice" }, nil, pairs)
    refute EasySsf.subject_matches_with?(s, { "sub" => "ext" }, nil, pairs)
    # a Hash of attribute and claim is a list of pairs as well
    assert EasySsf.subject_matches_with?(s, { "sub" => "alice" }, nil, { "userName" => "sub" })
    assert_equal 3, EasySsf::DEFAULT_SCIM_ATTRIBUTE_CLAIMS.size
  end

  def test_multi_valued_scim_attributes_match_by_any_value
    s = subject(
      {
        "format" => "scim",
        "uri" => "/Users/42",
        "emails" => [{ "value" => "Alice@Example.com", "primary" => true }, "alias@example.com", 3]
      }
    )
    pairs = [%w[emails email]]

    assert EasySsf.subject_matches_with?(s, { "email" => "alice@example.com" }, nil, pairs)
    assert EasySsf.subject_matches_with?(s, { "email" => "alias@example.com" }, nil, pairs)
    refute EasySsf.subject_matches_with?(s, { "email" => "bob@example.com" }, nil, pairs)
  end

  def test_complex_subject_with_other_members_only_does_not_match
    s = subject(Subjects.complex_members({ "device" => Subjects.opaque("d1"), "tenant" => Subjects.opaque("t1") }))

    refute matches?(s, claims(IDP, "alice", "d1"))
    refute matches?(EasySsf::Subject.empty, { "sub" => "alice" })
    refute matches?(subject(Subjects.scim("/Users/42")), { "sub" => "43" })
  end

  def test_numeric_claims_compare_as_text
    assert matches?(subject(Subjects.opaque("42")), { "sub" => 42 })
    assert matches?(subject(Subjects.iss_sub(IDP, "42")), { "iss" => IDP, "sub" => 42.0 })
  end

  # issuer scoping, SsfSessionTerminationEventHandlerTests and SsfSubjectClaimsMatcherTests

  OTHER_TENANT = "https://other-tenant.example"

  def terminated_by(transmitter, sessions, sub_id, logger: nil)
    before = sessions.logged_in.size
    handler = SessionTerminationHandler.new(sessions, logger: logger)
    handler.handle(context(transmitter.set_claims("CaepSessionRevoked", sub_id)))
    before - sessions.logged_in.size
  end

  def test_subject_of_an_issuer_the_transmitter_is_not_responsible_for_terminates_nothing
    transmitter = TestTransmitter.new
    sessions = Sessions.new([claims(OTHER_TENANT, "alice", "s1")])
    [
      Subjects.iss_sub(OTHER_TENANT, "alice"),
      user_and_session(Subjects.iss_sub(OTHER_TENANT, "alice"), Subjects.opaque("s1")),
      Subjects.complex_subject(session: Subjects.iss_sub(OTHER_TENANT, "s1"))
    ].each do |sub_id|
      log = StringIO.new

      assert_equal 0, terminated_by(transmitter, sessions, sub_id, logger: Logger.new(log)), sub_id.inspect
      assert_empty sessions.terminated, "the terminator was asked for #{sub_id}"
      assert_includes log.string, "not responsible"
    end
  end

  def test_sessions_are_terminated_within_the_issuers_of_the_transmitter
    transmitter = TestTransmitter.new
    # alice of the identity provider the transmitter speaks for, and alice of another tenant,
    # with the same email address and a session identifier that happens to be the same
    mine = { "iss" => IDP, "sub" => "alice", "sid" => "s1", "email" => "alice@example.com" }
    theirs = { "iss" => OTHER_TENANT, "sub" => "alice", "sid" => "s1", "email" => "alice@example.com" }
    anonymous = { "sub" => "alice", "sid" => "s1", "email" => "alice@example.com" }
    [
      Subjects.email("alice@example.com"), Subjects.opaque("s1"), Subjects.opaque("alice"),
      Subjects.complex_subject(session: Subjects.opaque("s1"))
    ].each do |sub_id|
      sessions = Sessions.new([mine, theirs, anonymous])

      assert_equal 1, terminated_by(transmitter, sessions, sub_id), sub_id.inspect
      assert_equal [theirs, anonymous], sessions.logged_in, sub_id.inspect
    end
  end

  def test_subject_of_a_further_issuer_of_the_transmitter_terminates_its_sessions
    transmitter = TestTransmitter.new
    sessions = Sessions.new(
      [claims(IDP, "alice", "s1"), claims(transmitter.issuer, "alice", "s2"), claims(OTHER_TENANT, "alice", "s3")]
    )

    assert_equal 1, terminated_by(transmitter, sessions, Subjects.iss_sub(IDP, "alice"))
    assert_equal 1, terminated_by(transmitter, sessions, Subjects.iss_sub(transmitter.issuer, "alice"))
    assert_equal [claims(OTHER_TENANT, "alice", "s3")], sessions.logged_in
  end

  def test_subject_matches_only_users_and_sessions_of_the_given_issuers
    alice = { "iss" => IDP, "sub" => "alice", "sid" => "s1", "email" => "alice@example.com" }
    # claims that do not tell their issuer never match within issuers
    no_issuer = { "sub" => "alice", "sid" => "s1", "email" => "alice@example.com" }
    [
      Subjects.email("alice@example.com"), Subjects.opaque("alice"), Subjects.opaque("s1"),
      Subjects.iss_sub(IDP, "alice"), Subjects.complex_subject(session: Subjects.opaque("s1")),
      Subjects.scim("/Users/42", external_id: "alice")
    ].each do |identifier|
      s = subject(identifier)

      assert EasySsf.subject_matches_within?(s, alice, issuers: [IDP]), "for #{identifier}"
      assert EasySsf.subject_matches_within?(s, alice, issuers: [OTHER_TENANT, IDP]), "for #{identifier}"
      assert EasySsf.subject_matches_within?(s, alice, issuers: nil), "for #{identifier}"
      refute EasySsf.subject_matches_within?(s, alice, issuers: [OTHER_TENANT]), identifier.inspect
      refute EasySsf.subject_matches_within?(s, alice, issuers: []), identifier.inspect
      refute EasySsf.subject_matches_within?(s, no_issuer, issuers: [IDP]), identifier.inspect
    end
  end
end
