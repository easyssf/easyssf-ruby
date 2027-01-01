# frozen_string_literal: true

require "bundler/setup"
require "minitest/autorun"
require "json"
require "logger"
require "rack/test"
require "easy_ssf/testing"
require "resource_server"

# The example resource server against the in-process test transmitter: it registers its stream,
# a pushed (or polled) session-revoked event revokes the session, and the API rejects the access
# token of that session from then on. The port of +test_resource_server.py+ of the Python example.
class ResourceServerTest < Minitest::Test
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  PUSH_HEADERS = {
    "HTTP_AUTHORIZATION" => ResourceServer::PUSH_AUTHORIZATION_HEADER, "CONTENT_TYPE" => "application/secevent+jwt"
  }.freeze
  ENVIRONMENT = %w[SSF_TRANSMITTER_ISSUER SSF_TOKEN_URI SSF_CLIENT_ID SSF_CLIENT_SECRET SSF_PUSH_URL].freeze

  def setup
    @loggers = [EasySsf.logger, ResourceServer.logger]
    EasySsf.logger = ResourceServer.logger = Logger.new(File::NULL)
  end

  def teardown
    EasySsf.logger, ResourceServer.logger = @loggers
  end

  # Runs the block with the environment variables of the example set to +values+ and the others
  # unset, pytest's +monkeypatch+.
  def with_environment(values = {})
    saved = ENV.to_h.slice(*ENVIRONMENT)
    ENVIRONMENT.each { |name| ENV.delete(name) }
    ENV.update(values)
    yield
  ensure
    ENVIRONMENT.each { |name| ENV.delete(name) }
    ENV.update(saved)
  end

  # The configuration of the example, pointed at the test transmitter.
  def config_for(transmitter, poll: false)
    config = with_environment { ResourceServer.receiver_config(poll: poll) }
    config.transmitter_issuer = transmitter.issuer
    config.allow_insecure_http = false
    config.oauth2.token_uri = transmitter.token_url
    config.oauth2.client_id = EasySsf::Testing::CLIENT_ID
    config.oauth2.client_secret = EasySsf::Testing::CLIENT_SECRET
    config.poll.interval = 0.05
    config
  end

  # Runs the block with the started application for the test transmitter: a client of the
  # application (a Rack::Test::Session) and the receiver, which is closed afterwards, as
  # <tt>bin/resource-server</tt> does.
  def with_application(transmitter, poll: false)
    receiver = ResourceServer.receiver(config: config_for(transmitter, poll: poll), http_client: transmitter.client)
    client = Rack::Test::Session.new(Rack::MockSession.new(ResourceServer.app(receiver), "localhost"))
    receiver.run { yield client, receiver }
    receiver
  end

  def bearer(access_token)
    { "HTTP_AUTHORIZATION" => "Bearer #{access_token}" }
  end

  # A session-revoked SET addressed to the stream the application registered.
  def session_revoked(transmitter, subject, session_id)
    claims = transmitter.set_claims(
      "CaepSessionRevoked",
      EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(transmitter.issuer, subject),
                                        session: EasySsf::Subjects.opaque(session_id))
    )
    claims["aud"] = EasySsf::Claims.audiences(transmitter.streams.first["aud"]).first
    transmitter.sign_set(claims)
  end

  # Python's test_receiver_config_has_the_defaults_of_the_go_example.
  def test_receiver_config_has_the_defaults_of_the_other_examples
    with_environment do
      config = ResourceServer.receiver_config(poll: false)

      assert_equal ResourceServer::DEFAULT_ISSUER, config.transmitter_issuer
      assert config.allow_insecure_http, "the compose setup is plain http"
      assert_equal "receiver", config.stream.management
      assert_equal ["CaepSessionRevoked"], config.stream.events_requested
      assert_equal ResourceServer::DEFAULT_PUSH_URL, config.push.delivery_endpoint_url
      assert_equal ResourceServer::PUSH_AUTHORIZATION_HEADER, config.push.expected_auth_header
      assert_equal "#{ResourceServer::DEFAULT_ISSUER}/protocol/openid-connect/token", config.oauth2.token_uri
      assert_equal "example-resource-server", config.oauth2.client_id
      assert_equal %w[ssf.read ssf.manage], config.oauth2.scopes
      assert_equal 600, config.revocation.ttl
      assert_equal "push", config.delivery_method
      assert_empty config.validate
      poll = ResourceServer.receiver_config(poll: true)

      assert_equal "poll", poll.delivery_method
      assert_equal "example-poll-receiver", poll.oauth2.client_id
      assert_equal 2, poll.poll.interval
      assert_equal "example-resource-server (poll)", poll.stream.description
      assert_empty poll.validate
    end
  end

  def test_receiver_config_reads_the_environment
    environment = {
      "SSF_TRANSMITTER_ISSUER" => "https://idp.example/realms/demo", "SSF_TOKEN_URI" => "https://idp.example/token",
      "SSF_CLIENT_ID" => "my-app", "SSF_CLIENT_SECRET" => "my-secret",
      "SSF_PUSH_URL" => "https://my-app.example/ssf/push"
    }
    with_environment(environment) do
      config = ResourceServer.receiver_config(poll: false)

      assert_equal "https://idp.example/realms/demo", config.transmitter_issuer
      refute config.allow_insecure_http
      assert_equal "https://idp.example/token", config.oauth2.token_uri
      assert_equal "my-app", config.oauth2.client_id
      assert_equal "my-secret", config.oauth2.client_secret
      assert_equal "https://my-app.example/ssf/push", config.push.delivery_endpoint_url
      assert_empty config.validate
    end
  end

  def test_registers_its_stream_and_rejects_the_access_token_of_a_revoked_session
    transmitter = TestTransmitter.new
    receiver = with_application(transmitter) do |client|
      eventually(what: "the stream registration") { transmitter.streams.size == 1 }
      stream = transmitter.streams.first

      assert_equal EasySsf::DeliveryMethod::PUSH.uri, stream.dig("delivery", "method")
      assert_equal ResourceServer::DEFAULT_PUSH_URL, stream.dig("delivery", "endpoint_url")
      assert_equal [EasySsf::EventTypes.resolve("CaepSessionRevoked")], stream["events_requested"]

      now = Time.now.utc
      access_token = transmitter.access_token_for("alice", "session-1", now)
      before = client.get("/api/me", {}, bearer(access_token))

      assert_equal 200, before.status, before.body
      assert_equal "application/json", before.content_type
      me = JSON.parse(before.body)

      assert_equal %w[alice session-1], me.values_at("subject", "sessionId")
      assert_equal now.iso8601, me["tokenIssuedAt"]

      pushed = client.post("/ssf/push", session_revoked(transmitter, "alice", "session-1"), PUSH_HEADERS)

      assert_equal 202, pushed.status, pushed.body

      after = client.get("/api/me", {}, bearer(access_token))

      assert_equal 401, after.status
      assert_equal EasySsf::REVOKED_WWW_AUTHENTICATE, after.headers["www-authenticate"]

      other = transmitter.access_token_for("alice", "session-2", now)

      assert_equal 200, client.get("/api/me", {}, bearer(other)).status, "another session of the same user"

      health = client.get("/health")

      assert_equal 200, health.status
      assert_equal "healthy", JSON.parse(health.body)["status"]
      assert_equal stream["stream_id"], JSON.parse(health.body)["transmitters"].first["streamId"]
    end

    refute_predicate receiver, :started?
  end

  def test_answers_401_with_the_bearer_challenges_of_rfc_6750 # rubocop:disable Naming/VariableNumber -- the name of the other ports
    transmitter = TestTransmitter.new
    with_application(transmitter) do |client|
      without = client.get("/api/me")

      assert_equal [401, "Bearer"], [without.status, without.headers["www-authenticate"]]
      basic = client.get("/api/me", {}, "HTTP_AUTHORIZATION" => "Basic dXNlcjpwYXNz")

      assert_equal [401, "Bearer"], [basic.status, basic.headers["www-authenticate"]]
      garbage = client.get("/api/me", {}, bearer("not-a-token"))

      assert_equal 401, garbage.status
      assert_equal 'Bearer error="invalid_token", error_description="the token is not a signed JWT"',
                   garbage.headers["www-authenticate"]
      foreign = TestTransmitter.new(host: "other.example").access_token_for("alice", "s1", Time.now)
      rejected = client.get("/api/me", {}, bearer(foreign))

      assert_equal 401, rejected.status
      assert_equal 'Bearer error="invalid_token", error_description="the token was not issued by the expected issuer"',
                   rejected.headers["www-authenticate"]
    end
  end

  # Not in the Python suite: the checks of AccessTokens that the challenges above do not reach.
  def test_rejects_access_tokens_that_are_forged_expired_or_not_signed
    transmitter = TestTransmitter.new
    claims = { "iss" => transmitter.issuer, "sub" => "alice", "sid" => "s1", "iat" => Time.now.to_i }
    jwt = EasySsf::Signing::JWT_TYPE
    forged = EasySsf::Testing.sign(EasySsf::Testing.generate_key(2048, transmitter.key.key_id), jwt,
                                   claims.merge("exp" => Time.now.to_i + 300))
    tokens = {
      "the signature of the token is invalid" => forged,
      "the token expired" => EasySsf::Testing.sign(transmitter.key, jwt, claims.merge("exp" => Time.now.to_i - 60)),
      "the token is not valid yet" => EasySsf::Testing.sign(
        transmitter.key, jwt, claims.merge("exp" => Time.now.to_i + 300, "nbf" => Time.now.to_i + 120)
      ),
      "the token is signed with the algorithm 'none', which is not accepted" => EasySsf::Testing.unsigned(
        claims.merge("exp" => Time.now.to_i + 300), jwt
      )
    }
    with_application(transmitter) do |client|
      tokens.each do |description, token|
        response = client.get("/api/me", {}, bearer(token))

        assert_equal 401, response.status, description
        assert_equal %(Bearer error="invalid_token", error_description="#{description}"),
                     response.headers["www-authenticate"]
      end
    end
  end

  def test_push_endpoint_accepts_only_the_transmitter
    transmitter = TestTransmitter.new
    with_application(transmitter) do |client|
      eventually(what: "the stream registration") { transmitter.streams.size == 1 }
      encoded_set = session_revoked(transmitter, "alice", "session-1")
      unauthenticated = client.post("/ssf/push", encoded_set, "CONTENT_TYPE" => "application/secevent+jwt")

      assert_equal 401, unauthenticated.status
      assert_equal "authentication_failed", JSON.parse(unauthenticated.body)["err"]
      invalid = client.post("/ssf/push", "not-a-security-event-token", PUSH_HEADERS)

      assert_equal 400, invalid.status
      assert_equal "en", invalid.headers["content-language"]
    end
  end

  def test_poll_profile_polls_the_stream_it_registered
    transmitter = TestTransmitter.new
    with_application(transmitter, poll: true) do |client|
      eventually(what: "the stream registration") { transmitter.streams.size == 1 }

      assert_equal EasySsf::DeliveryMethod::POLL.uri, transmitter.streams.first.dig("delivery", "method")
      access_token = transmitter.access_token_for("alice", "session-1", Time.now)

      assert_equal 200, client.get("/api/me", {}, bearer(access_token)).status
      transmitter.queue_set(session_revoked(transmitter, "alice", "session-1"))
      eventually(what: "the acknowledgement") { transmitter.acknowledged_sets.size == 1 }
      after = client.get("/api/me", {}, bearer(access_token))

      assert_equal 401, after.status
      assert_equal EasySsf::REVOKED_WWW_AUTHENTICATE, after.headers["www-authenticate"]
      assert_equal "poll", JSON.parse(client.get("/health").body)["transmitters"].first["delivery"]
    end
  end
end
