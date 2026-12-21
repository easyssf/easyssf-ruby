# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"
require "easy_ssf/rack"
require "easy_ssf/testing"

# SsfTokenRevocationTests of the Java library: tests/test_revocation.py of the Python port, the
# revocation tests of receiver/processor_test.go of the Go port and tests/token_revocation.rs of
# the Rust port.
#
# Changed, because they test what only Python has: test_revocation_middleware_awaits_an_async_extractor
# is test_revocation_middleware_takes_the_extractor_as_a_block (there is no async extractor, a
# block is the second way to give one), and test_revocation_middleware_passes_other_scopes_through
# (Rack has no lifespan or websocket scopes) checks that the env is passed on untouched instead.
class RevocationTest < Minitest::Test
  IDP = "https://idp.example"
  Subjects = EasySsf::Subjects
  TestTransmitter = EasySsf::Testing::TestTransmitter
  InMemoryTokenRevocationStore = EasySsf::InMemoryTokenRevocationStore
  TokenRevocationHandler = EasySsf::TokenRevocationHandler
  TokenClaims = EasySsf::TokenClaims
  RevocationMiddleware = EasySsf::Rack::RevocationMiddleware

  # A store that records what it is asked.
  class Recording
    include EasySsf::TokenRevocationStore

    attr_accessor :calls

    def initialize
      @calls = []
    end

    def revoke_session(issuer, session_id); end

    def revoke_subject(issuer, subject, revoked_at); end

    def session_revoked?(issuer, session_id)
      @calls << ["session", issuer, session_id]
      false
    end

    def subject_revoked_at(issuer, subject)
      @calls << ["subject", issuer, subject]
      nil
    end
  end

  # A store that is down.
  class Failing < EasySsf::InMemoryTokenRevocationStore
    def session_revoked?(_issuer, _session_id)
      raise IOError, "down"
    end
  end

  def claims(issuer, subject = nil, session = nil, issued_at: nil)
    TokenClaims.new(issuer: issuer, subject: subject, session_id: session, issued_at: issued_at)
  end

  def context(set_claims)
    token = EasySsf::EventToken.from_claims(set_claims)

    refute_nil token
    # the test transmitter is an SSF service next to the identity provider that issues the
    # tokens: it is given the issuer of that
    EasySsf::EventContext.new(token, EasySsf::DeliveryMethod::PUSH, [IDP])
  end

  def revoke(transmitter, store, event_type, subject, handler = nil)
    handler = TokenRevocationHandler.new(store) if handler.nil?
    handler.handle(context(transmitter.set_claims(event_type, subject)))
  end

  def now
    Time.now.utc
  end

  def revoked?(store, claims)
    EasySsf.revoked?(store, claims)
  end

  # the handler

  def test_session_event_revokes_tokens_of_that_session_only
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    subject = Subjects.complex_subject(user: Subjects.iss_sub(IDP, "alice"), session: Subjects.opaque("s1"))
    revoke(transmitter, store, "CaepSessionRevoked", subject)

    assert revoked?(store, claims(IDP, "alice", "s1"))
    refute revoked?(store, claims(IDP, "alice", "s2"))
    refute revoked?(store, claims(IDP, "alice"))
    assert store.session_revoked?(IDP, "s1")
  end

  def test_user_event_revokes_tokens_issued_up_to_the_event
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    before = now
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))

    assert revoked?(store, claims(IDP, "alice", issued_at: before - 5))
    assert revoked?(store, claims(IDP, "alice", "any")), "without iat: revoked"
    refute revoked?(store, claims(IDP, "alice", issued_at: before + 60))
    refute revoked?(store, claims(IDP, "bob", issued_at: before - 5))
    refute_nil store.subject_revoked_at(IDP, "alice")
    refute revoked?(store, claims("https://other.example", "alice")), "scoped to the issuer"
  end

  def test_opaque_subject_revokes_matching_session_and_subject
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.opaque("xyz"))
    issuer = transmitter.issuer

    assert revoked?(store, claims(issuer, nil, "xyz"))
    assert revoked?(store, claims(issuer, "xyz", issued_at: now - 1))
    refute revoked?(store, claims(issuer, "other", "other"))
  end

  def test_revocations_are_scoped_to_the_issuer
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    subject = Subjects.complex_subject(user: Subjects.iss_sub(IDP, "alice"), session: Subjects.opaque("s1"))
    revoke(transmitter, store, "CaepSessionRevoked", subject)

    refute revoked?(store, claims("https://other-idp.example", "alice", "s1"))
    refute revoked?(store, TokenClaims.new(issuer: nil, subject: "alice", session_id: "s1"))
    refute revoked?(store, TokenClaims.new(issuer: "", subject: "alice", session_id: "s1"))
  end

  def test_session_is_revoked_at_the_issuer_of_its_user
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    subject = Subjects.complex_subject(user: Subjects.iss_sub(IDP, "alice"), session: Subjects.opaque("s1"))
    revoke(transmitter, store, "CaepSessionRevoked", subject)

    assert store.session_revoked?(IDP, "s1")
    refute store.session_revoked?(transmitter.issuer, "s1")
    # a session without a user is revoked at the transmitter
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.complex_subject(session: Subjects.opaque("s2")))

    assert store.session_revoked?(transmitter.issuer, "s2")
    # a session identifier that names its issuer is revoked there
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.complex_subject(session: Subjects.iss_sub(IDP, "s3")))

    assert store.session_revoked?(IDP, "s3")
  end

  def test_identifier_of_a_further_issuer_of_the_transmitter_is_revoked_at_that_issuer
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.iss_sub(IDP, "alice"))
    # an identifier without issuer is one of the transmitter itself
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.opaque("bob"))

    assert revoked?(store, claims(IDP, "alice")), "alice at the further issuer"
    refute revoked?(store, claims(transmitter.issuer, "alice"))
    assert revoked?(store, claims(transmitter.issuer, "bob")), "bob at the transmitter"
    refute revoked?(store, claims(IDP, "bob"))
  end

  def test_subject_of_an_issuer_the_transmitter_is_not_responsible_for_revokes_nothing
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    log = StringIO.new
    handler = TokenRevocationHandler.new(store, logger: Logger.new(log))
    other = "https://other-tenant.example"
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.iss_sub(other, "alice"), handler)
    revoke(
      transmitter, store, "CaepSessionRevoked",
      Subjects.complex_subject(user: Subjects.iss_sub(other, "alice"), session: Subjects.opaque("s1")), handler
    )
    revoke(
      transmitter, store, "CaepSessionRevoked",
      Subjects.complex_subject(session: Subjects.iss_sub(other, "s1")), handler
    )

    assert_equal 0, store.size, "the transmitter revoked tokens of an issuer it is not responsible for"
    assert_equal 3, log.string.scan("not responsible").size
  end

  def test_user_event_revokes_all_tokens_of_the_user_even_if_its_subject_names_a_session
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    handler = TokenRevocationHandler.new(store, user_event_types: ["CaepCredentialChange"])
    subject = Subjects.complex_subject(user: Subjects.iss_sub(IDP, "alice"), session: Subjects.opaque("s1"))
    revoke(transmitter, store, "CaepCredentialChange", subject, handler)
    before = now - 60

    assert revoked?(store, claims(IDP, "alice", "s2", issued_at: before)), "the other sessions of the user as well"
    refute revoked?(store, claims(IDP, "bob", "s3", issued_at: before))
  end

  def test_user_event_that_only_names_a_session_revokes_that_session
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    handler = TokenRevocationHandler.new(store, user_event_types: ["CaepCredentialChange"])
    revoke(
      transmitter, store, "CaepCredentialChange",
      Subjects.complex_subject(session: Subjects.iss_sub(IDP, "s1")), handler
    )

    assert revoked?(store, claims(IDP, "alice", "s1")), "the session the subject names"
    refute revoked?(store, claims(IDP, "alice", "s2")), "and only that"
  end

  def test_ignores_other_events_and_subjects_without_session_or_subject
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    quiet = Logger.new(StringIO.new)
    subject = Subjects.complex_subject(user: Subjects.iss_sub(IDP, "alice"), session: Subjects.opaque("s1"))
    revoke(transmitter, store, "CaepCredentialChange", subject)

    refute store.session_revoked?(IDP, "s1")
    handler = TokenRevocationHandler.new(store, logger: quiet)
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.email("alice@example.com"), handler)

    refute revoked?(store, claims(IDP, "alice@example.com"))
    revoke(transmitter, store, "CaepSessionRevoked", nil, handler)

    assert_equal 0, store.size
    # user event types revoke the user even if the event names a session
    handler = TokenRevocationHandler.new(store, session_event_types: [], user_event_types: ["CaepCredentialChange"])
    revoke(transmitter, store, "CaepCredentialChange", subject, handler)

    refute store.session_revoked?(IDP, "s1")
    refute_nil store.subject_revoked_at(IDP, "alice")
  end

  def test_user_event_without_a_session_member_revokes_the_user_at_the_event_time
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    handler = TokenRevocationHandler.new(store, user_event_types: ["CaepCredentialChange"])

    assert_equal ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"], handler.session_event_types
    assert_equal ["https://schemas.openid.net/secevent/caep/event-type/credential-change"], handler.user_event_types
    set_claims = transmitter.set_claims_with_payload(
      "CaepCredentialChange", Subjects.iss_sub(IDP, "alice"), { "event_timestamp" => 1_700_000_000 }
    )
    handler.handle(context(set_claims))

    assert_equal Time.at(1_700_000_000).utc, store.subject_revoked_at(IDP, "alice")
  end

  def test_event_without_sid_or_sub_is_logged_and_revokes_nothing
    transmitter = TestTransmitter.new
    store = InMemoryTokenRevocationStore.new
    log = StringIO.new
    handler = TokenRevocationHandler.new(store, logger: Logger.new(log, level: Logger::WARN))
    revoke(transmitter, store, "CaepSessionRevoked", Subjects.email("alice@example.com"), handler)

    assert_includes log.string, "no tokens were revoked"
    assert_includes log.string, "event=CaepSessionRevoked"
    assert_equal 0, store.size
  end

  # the store

  def test_revocations_expire
    clock = EasySsf::Testing::ManualClock.new
    store = InMemoryTokenRevocationStore.new(ttl: 60, clock: clock)
    store.revoke_session(IDP, "s1")
    store.revoke_subject(IDP, "alice", clock.now)
    clock.advance(59)

    assert store.session_revoked?(IDP, "s1")
    refute_nil store.subject_revoked_at(IDP, "alice")
    clock.advance(2)

    refute store.session_revoked?(IDP, "s1")
    assert_nil store.subject_revoked_at(IDP, "alice")
    # expired revocations are purged on the next write, or on demand
    assert_equal 2, store.size
    store.purge

    assert_equal 0, store.size
    store.revoke_session(IDP, "s2")
    clock.advance(61)
    store.revoke_session(IDP, "s3")

    assert_equal 1, store.size
  end

  def test_event_delivered_late_does_not_shorten_more_recent_revocation
    clock = EasySsf::Testing::ManualClock.new
    store = InMemoryTokenRevocationStore.new(ttl: 3600, clock: clock)
    at = clock.now
    store.revoke_subject(IDP, "alice", at)
    store.revoke_subject(IDP, "alice", at - 600)

    assert_equal at, store.subject_revoked_at(IDP, "alice")
    assert revoked?(store, claims(IDP, "alice", issued_at: at - 300))
    # a more recent revocation moves the time forward
    store.revoke_subject(IDP, "alice", at + 600)

    assert_equal at + 600, store.subject_revoked_at(IDP, "alice")
  end

  def test_store_defaults
    store = InMemoryTokenRevocationStore.new(ttl: 0)

    assert_equal "#<EasySsf::InMemoryTokenRevocationStore ttl=#{EasySsf::DEFAULT_REVOCATION_TTL} size=0>", store.inspect
    assert_equal 86_400, EasySsf::DEFAULT_REVOCATION_TTL
    assert_equal ["CaepSessionRevoked"], EasySsf::DEFAULT_SESSION_EVENT_TYPES
    handler = TokenRevocationHandler.new(store)

    assert_respond_to handler, :handle
    assert_same handler, EasySsf.as_handler(handler)
  end

  def test_is_revoked_asks_the_store_only_for_what_the_token_carries
    store = Recording.new

    refute revoked?(store, TokenClaims.new)
    refute revoked?(store, claims("", "alice", "s1"))
    refute revoked?(store, claims(nil, "alice", "s1"))
    assert_empty store.calls, "a token without an issuer is not revoked, without asking"
    refute revoked?(store, claims(IDP, nil, "s1"))
    assert_equal [["session", IDP, "s1"]], store.calls
    store.calls = []

    refute revoked?(store, claims(IDP, "alice", "s1"))
    assert_equal [["session", IDP, "s1"], ["subject", IDP, "alice"]], store.calls
    refute EasySsf.reject_if_revoked(store, nil)
  end

  def test_in_memory_store_is_safe_for_concurrent_use
    # Ruby only: the stores are shared between the threads of the receiver and of the application
    store = InMemoryTokenRevocationStore.new
    threads = Array.new(8) do |t|
      Thread.new do
        100.times do |i|
          store.revoke_session(IDP, "s#{t}-#{i}")
          store.revoke_subject(IDP, "u#{t}-#{i}", now)
          store.session_revoked?(IDP, "s#{t}-#{i}")
        end
      end
    end
    threads.each(&:join)

    assert_equal 1600, store.size
  end

  # the Rack middleware

  OK = ->(_env) { [200, { "content-type" => "text/plain" }, ["orders"]] }

  def session_of(env)
    session = env["HTTP_X_SESSION"]
    session.nil? ? nil : claims(IDP, "alice", session)
  end

  def get(app, path, headers = {})
    env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => path, "SERVER_NAME" => "app.example" }.merge(headers)
    status, response_headers, body = app.call(env)
    [status, response_headers, body.join]
  end

  def test_revocation_middleware_rejects_revoked_tokens
    store = InMemoryTokenRevocationStore.new
    store.revoke_session(IDP, "s1")
    app = RevocationMiddleware.new(OK, store: store, extract: method(:session_of))
    status, headers, body = get(app, "/api/orders", "HTTP_X_SESSION" => "s1")

    assert_equal 401, status
    assert_equal EasySsf::REVOKED_WWW_AUTHENTICATE, headers["www-authenticate"]
    assert_equal 'Bearer error="invalid_token", error_description="The token was revoked"', headers["www-authenticate"]
    assert_equal "", body
    status, _headers, body = get(app, "/api/orders", "HTTP_X_SESSION" => "s2")

    assert_equal 200, status
    assert_equal "orders", body
    # a request without a token passes
    assert_equal 200, get(app, "/api/orders").first
  end

  def test_revocation_middleware_takes_the_extractor_as_a_block
    store = InMemoryTokenRevocationStore.new
    store.revoke_subject(IDP, "alice", now)
    app = RevocationMiddleware.new(OK, store: store) { |_env| claims(IDP, "alice", issued_at: now - 60) }

    assert_equal 401, get(app, "/api/orders").first
    assert_raises(ArgumentError) { RevocationMiddleware.new(OK, store: store) }
    assert_raises(ArgumentError) { RevocationMiddleware.new(OK, store: store, extract: OK) { |_env| nil } }
  end

  def test_revocation_middleware_answers_503_when_the_store_fails
    log = StringIO.new
    app = RevocationMiddleware.new(OK, store: Failing.new, extract: method(:session_of), logger: Logger.new(log))
    status, headers, body = get(app, "/api/orders", "HTTP_X_SESSION" => "s1")

    assert_equal 503, status
    assert_equal "text/plain; charset=utf-8", headers["content-type"]
    assert_equal "revocation check failed\n", body
    assert_includes log.string, "revocation check failed"
  end

  def test_revocation_middleware_passes_other_scopes_through
    seen = []
    inner = lambda do |env|
      seen << env
      [204, {}, []]
    end
    middleware = RevocationMiddleware.new(inner, store: InMemoryTokenRevocationStore.new, extract: method(:session_of))
    env = { "REQUEST_METHOD" => "OPTIONS", "PATH_INFO" => "*" }

    assert_equal [204, {}, []], middleware.call(env)
    assert_equal 1, seen.size
    assert_same env, seen.first
  end

  def test_expired_revocations_are_removed_now_and_then_not_with_every_revocation
    clock = EasySsf::Testing::ManualClock.new
    store = InMemoryTokenRevocationStore.new(ttl: 600, clock: clock)
    store.revoke_session(IDP, "s1")
    store.revoke_subject(IDP, "alice", clock.now)
    clock.advance(601)
    # expired: no longer answered, although still in memory
    refute revoked?(store, claims(IDP, "alice", "s1"))
    store.revoke_session(IDP, "s2")

    assert_equal 1, store.size, "the expired ones are removed with the revocation that follows"
    # not again within a minute
    clock.advance(541)
    store.revoke_session(IDP, "s3")
    clock.advance(30)
    store.revoke_session(IDP, "s4")
    clock.advance(20)
    store.revoke_session(IDP, "s5")

    assert_equal 4, store.size, "s2 expired and stays until the next cleanup"
    clock.advance(15)
    store.revoke_session(IDP, "s6")

    assert_equal 4, store.size, "s2 removed a minute after the last cleanup"
  end

  def test_expired_revocation_that_was_not_removed_yet_does_not_count_for_a_revocation_that_follows
    clock = EasySsf::Testing::ManualClock.new
    store = InMemoryTokenRevocationStore.new(ttl: 600, clock: clock)
    late = clock.now + 3600
    store.revoke_subject(IDP, "alice", late)
    # a revocation that is still valid is not shortened by an event delivered late
    early = clock.now - 3600
    store.revoke_subject(IDP, "alice", early)

    assert_equal late, store.subject_revoked_at(IDP, "alice")
    # keep the cleanup away: it ran a moment ago when the revocation expires
    clock.advance(570)
    store.revoke_session(IDP, "s1")
    clock.advance(40)
    store.revoke_subject(IDP, "alice", early)

    assert_equal early, store.subject_revoked_at(IDP, "alice"), "the expired revocation counted"
  end

  def test_many_revocations_at_once_do_not_go_through_all_revocations_each_time
    store = InMemoryTokenRevocationStore.new(ttl: 3600)
    started = now
    50_000.times { |i| store.revoke_subject(IDP, "user-#{i}", started) }

    assert_equal 50_000, store.size
    assert_operator now - started, :<, 5
  end
end
