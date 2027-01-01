# frozen_string_literal: true

require "test_helper"

# The session store as the session terminator of the receiver and the revocation check: the port
# of +sessions_test.go+ of the oidc-client example of the Go port.
class SessionsTest < Minitest::Test
  include Support

  IDP = "https://idp.example"

  def test_session_revoked_event_ends_the_local_session
    transmitter = EasySsf::Testing::TestTransmitter.new
    sessions = OidcClient::Sessions.new
    logged_in(sessions, IDP, "alice", "s1")
    logged_in(sessions, IDP, "alice", "s2")
    logged_in(sessions, IDP, "bob", "s3")
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.expected_audience = EasySsf::Testing::AUDIENCE
    # the test transmitter is not the identity provider the users logged in at
    config.subject_issuers = [IDP]
    receiver = EasySsf::Receiver.new(config, http_client: transmitter.client, session_terminator: sessions,
                                             logger: quiet)

    set = transmitter.set("CaepSessionRevoked", session_of(IDP, "alice", "s1"))

    assert_equal 202, receiver.push_handler.handle(nil, set).status
    assert_equal 2, sessions.size, "s1 ended"
    # a credential change ends all sessions of the user, whatever session the event names
    set = transmitter.set("CaepCredentialChange", session_of(IDP, "alice", "s2"))

    assert_equal 202, receiver.push_handler.handle(nil, set).status
    assert_equal 1, sessions.size, "all of alice ended"
  end

  def test_terminator_ends_the_sessions_the_subject_names
    sessions = OidcClient::Sessions.new
    first = logged_in(sessions, IDP, "alice", "s1")
    second = logged_in(sessions, IDP, "alice", "s2")
    sessions.start # a session without a user, a login in progress

    terminated = ->(identifier, issuers = [IDP]) { sessions.terminate_sessions(subject(identifier), issuers) }

    assert_equal 0, terminated.call(Subjects.opaque("s9"))
    assert_equal 0, terminated.call(session_of("https://other.example", "alice", "s1"))
    # within the issuers of the transmitter only: the session of a user of another issuer stays
    assert_equal 0, terminated.call(Subjects.opaque("s1"), ["https://other.example"])
    assert_equal 1, terminated.call(session_of(IDP, "alice", "s1"))
    assert_nil sessions.find(first.id)
    assert_same second, sessions.find(second.id)
    assert_equal 1, terminated.call(Subjects.iss_sub(IDP, "alice"))
    assert_equal 1, sessions.size, "the session without a user stays"
  end

  def subject(identifier)
    EasySsf::Subject.from_claims(identifier)
  end

  def test_revocation_check_ends_a_session_revoked_after_the_login
    sessions = OidcClient::Sessions.new
    session = logged_in(sessions, IDP, "alice", "s1")
    store = EasySsf::InMemoryTokenRevocationStore.new
    # the application behind the check: 200 in a session, 401 without one
    pages = lambda do |env|
      id = Rack::Request.new(env).cookies[OidcClient::Sessions::COOKIE]
      [sessions.find(id).nil? ? 401 : 200, {}, []]
    end
    client = Rack::MockRequest.new(OidcClient::RevocationCheck.new(pages, sessions: sessions, store: store))
    cookie = { "HTTP_COOKIE" => "#{OidcClient::Sessions::COOKIE}=#{session.id}" }

    assert_equal 200, client.get("/", cookie).status, "alive"
    store.revoke_subject(IDP, "alice", Time.now.utc)

    assert_equal 401, client.get("/", cookie).status
    assert_nil sessions.find(session.id)
    assert_equal 401, client.get("/").status, "a request without a session passes the check"
  end

  def test_revocation_check_leaves_a_session_established_after_the_revocation
    sessions = OidcClient::Sessions.new
    store = EasySsf::InMemoryTokenRevocationStore.new
    store.revoke_subject(IDP, "alice", Time.now.utc - 3600)
    store.revoke_session(IDP, "s0")
    session = logged_in(sessions, IDP, "alice", "s1")
    client = Rack::MockRequest.new(
      OidcClient::RevocationCheck.new(->(_env) { [200, {}, []] }, sessions: sessions, store: store)
    )

    assert_equal 200, client.get("/", "HTTP_COOKIE" => "#{OidcClient::Sessions::COOKIE}=#{session.id}").status
    assert_same session, sessions.find(session.id)
  end

  def test_login_gives_the_session_a_fresh_id
    sessions = OidcClient::Sessions.new
    session = sessions.start
    before = session.id
    session.login = OidcClient::LoginState.new(state: "state", nonce: "nonce", verifier: "verifier")
    sessions.log_in(session, user(IDP, "alice", "s1"))

    refute_equal before, session.id
    assert_nil sessions.find(before)
    assert_same session, sessions.find(session.id)
    assert_nil session.login
    assert_equal "alice", session.user.username
    sessions.delete(session)

    assert_equal 0, sessions.size
    assert_nil sessions.find(nil)
  end
end
