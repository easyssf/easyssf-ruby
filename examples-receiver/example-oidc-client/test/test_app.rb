# frozen_string_literal: true

require "test_helper"

# The application end to end against the in-process +TestTransmitter+, no Keycloak: the pages,
# the login, and what the example is about, a SET pushed to /ssf/push that ends a local session.
class AppTest < Minitest::Test
  include Rack::Test::Methods
  include Support

  COOKIE = OidcClient::Sessions::COOKIE

  def setup
    @transmitter = EasySsf::Testing::TestTransmitter.new
    @provider = Provider.new(@transmitter)
    @application = build_application(@provider)
    @sessions = @application.sessions
    @issuer = @transmitter.issuer
  end

  def app
    @app ||= Rack::Lint.new(@application.rack_app)
  end

  # A browser with the session of a user who logged in.
  def browser_of(sub, sid)
    session = logged_in(@sessions, @issuer, sub, sid)
    browser = Rack::Test::Session.new(app)
    browser.set_cookie("#{COOKIE}=#{session.id}")
    browser
  end

  def push(set, headers = PUSH_HEADERS)
    Rack::Test::Session.new(app).post("/ssf/push", set, headers)
  end

  # Follows GET /login to the provider and back to the callback, as the browser of a user who
  # logs in does.
  def log_in(sub, sid)
    get "/login"

    assert_equal 302, last_response.status
    get CALLBACK, @provider.authorize(last_response.location, sub: sub, sid: sid)
  end

  CALLBACK = OidcClient::CALLBACK_PATH

  # -- session termination -------------------------------------------------------------------------------

  def test_session_revoked_set_ends_the_session_and_the_next_request_is_sent_to_the_login
    alice = browser_of("alice", "s1")

    assert_equal 200, alice.get("/").status
    assert_includes alice.last_response.body, "Hello alice"
    assert_equal 200, alice.get("/auth/check").status

    pushed = push(@transmitter.set("CaepSessionRevoked", session_of(@issuer, "alice", "s1")))

    assert_equal 202, pushed.status
    assert_equal 0, @sessions.size, "the session is gone"
    assert_equal 401, alice.get("/auth/check").status, "the page notices"
    alice.get("/")

    assert_equal 302, alice.last_response.status
    assert_equal "#{BASE_URL}/login", alice.last_response.location
  end

  def test_set_for_another_session_leaves_the_session_alone
    alice = browser_of("alice", "s1")
    other_tab = browser_of("alice", "s2")
    bob = browser_of("bob", "s3")

    assert_equal 202, push(@transmitter.set("CaepSessionRevoked", session_of(@issuer, "alice", "s2"))).status
    assert_equal 200, alice.get("/").status, "another session of the same user"
    assert_equal 200, bob.get("/").status
    assert_equal 302, other_tab.get("/").status
    # the same session id at another issuer is another session
    foreign = session_of("https://other.example", "alice", "s1")

    assert_equal 202, push(@transmitter.set("CaepSessionRevoked", foreign)).status
    assert_equal 200, alice.get("/").status
    assert_equal 2, @sessions.size
  end

  def test_credential_change_ends_all_sessions_of_the_user
    alice = browser_of("alice", "s1")
    other_tab = browser_of("alice", "s2")
    bob = browser_of("bob", "s3")

    assert_equal 202, push(@transmitter.set("CaepCredentialChange", Subjects.iss_sub(@issuer, "alice"))).status
    assert_equal 302, alice.get("/").status
    assert_equal 302, other_tab.get("/").status
    assert_equal 200, bob.get("/").status
  end

  def test_set_without_the_authorization_header_or_of_another_signer_ends_nothing
    alice = browser_of("alice", "s1")
    set = @transmitter.set("CaepSessionRevoked", session_of(@issuer, "alice", "s1"))

    assert_equal 401, push(set, { "CONTENT_TYPE" => "application/secevent+jwt" }).status
    forged = EasySsf::Testing.sign(EasySsf::Testing.generate_key(2048, "forged"), "secevent+jwt",
                                   @transmitter.set_claims("CaepSessionRevoked", session_of(@issuer, "alice", "s1")))

    assert_equal 400, push(forged).status
    assert_equal 200, alice.get("/").status
    assert_equal 405, Rack::Test::Session.new(app).get("/ssf/push").status
  end

  # -- pages ---------------------------------------------------------------------------------------------

  def test_request_without_a_session_is_sent_to_the_login
    get "/"

    assert_equal [302, "#{BASE_URL}/login"], [last_response.status, last_response.location]
    get "/auth/check"

    assert_equal 401, last_response.status
    assert_equal "no-store", last_response.headers["cache-control"]
    post "/logout"

    assert_equal 403, last_response.status
  end

  def test_home_page_shows_the_user_and_escapes_what_it_shows
    session = logged_in(@sessions, @issuer, "<b>alice</b>", "s1")
    set_cookie "#{COOKIE}=#{session.id}"
    get "/"

    assert_equal 200, last_response.status
    assert_includes last_response.body, "Hello &lt;b&gt;alice&lt;/b&gt;"
    refute_includes last_response.body, "<b>alice</b>"
    assert_includes last_response.body, %(name="_csrf" value="#{session.csrf}")
    assert_includes last_response.body, %(href="#{@issuer}/account")
    get "/auth/check"

    assert_equal({ "user" => "<b>alice</b>", "sid" => "s1", "localSession" => session.id },
                 JSON.parse(last_response.body).except("checkedAt"))
  end

  def test_health_is_the_health_of_the_receiver
    get "/health"

    assert_equal 200, last_response.status
    assert_equal "application/json", last_response.headers["content-type"]
    assert_includes %w[healthy degraded], JSON.parse(last_response.body)["status"]
  end

  # -- the login -----------------------------------------------------------------------------------------

  def test_login_sends_the_browser_to_the_provider_and_the_callback_logs_the_user_in
    get "/login"

    assert_equal 302, last_response.status
    cookie = last_response.headers["set-cookie"]

    assert_match(%r{\A#{COOKIE}=\h{32}; path=/; httponly; samesite=lax\z}i, cookie)
    before = rack_mock_session.cookie_jar[COOKIE]
    query = URI.decode_www_form(URI(last_response.location).query).to_h

    assert_equal "#{@issuer}/oidc/auth", last_response.location.split("?").first
    assert_equal "#{BASE_URL}#{CALLBACK}", query["redirect_uri"]
    assert_equal "S256", query["code_challenge_method"]
    login = @sessions.find(before).login

    assert_equal [login.state, login.nonce, OidcClient::Oidc.code_challenge(login.verifier)],
                 query.values_at("state", "nonce", "code_challenge")

    get CALLBACK, @provider.authorize(last_response.location, sub: "alice", sid: "s1")

    assert_equal [302, "#{BASE_URL}/"], [last_response.status, last_response.location]
    after = rack_mock_session.cookie_jar[COOKIE]

    refute_equal before, after, "a fresh session id after the login"
    assert_nil @sessions.find(before)
    assert_equal "s1", @sessions.find(after).user.sid
    get "/"

    assert_equal 200, last_response.status
    assert_includes last_response.body, "Hello alice"
    # and the event about the session of the ID token ends it
    assert_equal 202, push(@transmitter.set("CaepSessionRevoked", session_of(@issuer, "alice", "s1"))).status
    get "/"

    assert_equal [302, "#{BASE_URL}/login"], [last_response.status, last_response.location]
  end

  def test_callback_with_the_wrong_state_is_rejected
    get "/login"
    params = @provider.authorize(last_response.location, sub: "alice", sid: "s1")
    get CALLBACK, params.merge("state" => "state-of-an-attacker")

    assert_equal 401, last_response.status
    assert_includes last_response.body, "Login failed"
    assert_includes last_response.body, "the state of the callback is not the one of the login"
    assert_equal 0, @provider.token_requests, "the code is not exchanged"
    assert_nil @sessions.find(rack_mock_session.cookie_jar[COOKIE]).user
    # the state was good for one callback: the right one does not log in either now
    get CALLBACK, params

    assert_equal 401, last_response.status
    assert_includes last_response.body, "no login in progress"
    get "/"

    assert_equal 302, last_response.status
  end

  def test_callback_without_a_session_starts_the_login
    get CALLBACK, { "code" => "code", "state" => "state" }

    assert_equal [302, "#{BASE_URL}/login"], [last_response.status, last_response.location]
    assert_equal 0, @provider.token_requests
  end

  def test_callback_of_another_browser_does_not_log_in
    get "/login"
    params = @provider.authorize(last_response.location, sub: "alice", sid: "s1")
    # the browser of an attacker, with a login of its own in progress
    other = Rack::Test::Session.new(app)
    other.get("/login")
    other.get(CALLBACK, params)

    assert_equal 401, other.last_response.status
    assert_equal 0, @provider.token_requests
  end

  def test_login_fails_with_a_page_when_the_provider_cannot_be_reached
    down = EasySsf::Testing.client_for { |_request| raise Faraday::ConnectionFailed, "connection refused" }
    application = OidcClient.build(app_config(@issuer), receiver_config: receiver_config(@transmitter),
                                                        http_client: down, logger: quiet)
    browser = Rack::Test::Session.new(Rack::Lint.new(application.rack_app))

    assert_equal 302, browser.get("/").status
    browser.get("/login")

    assert_equal 502, browser.last_response.status
    assert_includes browser.last_response.body, "could not discover the OpenID Provider"
    assert_equal 200, browser.get("/health").status
  end

  # -- the logout ----------------------------------------------------------------------------------------

  def test_logout_ends_the_session_and_sends_the_browser_to_the_end_session_endpoint
    log_in("alice", "s1")
    session = @sessions.find(rack_mock_session.cookie_jar[COOKIE])
    post "/logout", { "_csrf" => "not-the-token" }

    assert_equal 403, last_response.status
    assert_equal 1, @sessions.size
    post "/logout", { "_csrf" => session.csrf }

    assert_predicate last_response, :redirect?
    query = URI.decode_www_form(URI(last_response.location).query).to_h

    assert_equal "#{@issuer}/oidc/logout", last_response.location.split("?").first
    assert_equal session.user.id_token, query["id_token_hint"]
    assert_equal "#{BASE_URL}/", query["post_logout_redirect_uri"]
    assert_equal 0, @sessions.size
    get "/"

    assert_equal 302, last_response.status
  end
end
