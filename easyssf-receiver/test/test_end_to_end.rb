# frozen_string_literal: true

require "test_helper"
require "json"
require "logger"
require "rack"
require "rack/builder"
require "rack/lint"
require "rack/mock_request"
require "easyssf/receiver"
require "easyssf/receiver/rack"
require "easyssf/testing"

# Not in the Python suite: the two documented ways to use the receiver, from a configuration as a
# parsed YAML file holds it to the handler of the application, against the +TestTransmitter+.
# Push: the Rack applications of a +config.ru+. Poll: a stream the receiver manages.
class EndToEndTest < Minitest::Test
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  SECRET = "Bearer s3cr3t"
  SET_HEADERS = { "HTTP_AUTHORIZATION" => SECRET, "CONTENT_TYPE" => "application/secevent+jwt" }.freeze
  ORDERS = ->(_env) { [200, { "content-type" => "application/json" }, ['["order-1"]']] }

  # Remembers the events it handled, on whatever thread they arrive.
  class Audit
    def initialize
      @lock = Mutex.new
      @events = []
    end

    def call(context)
      @lock.synchronize { @events << [context.delivery_method.to_s, context.subject.session_id] }
    end

    def events
      @lock.synchronize { @events.dup }
    end
  end

  # The claims of the access token of a request, as the middleware that validated the token
  # would leave them in the env. The test reads them from the token without verifying it; a
  # resource server verifies the token first.
  def token_claims(env)
    token = env["HTTP_AUTHORIZATION"].to_s[/\ABearer (.+)\z/, 1]
    return nil if token.nil?

    claims = EasySsf::Testing.claims_of(token)
    EasySsf::TokenClaims.new(issuer: claims["iss"], subject: claims["sub"], session_id: claims["sid"],
                             issued_at: Time.at(claims["iat"]).utc)
  end

  # The subject of a session-revoked event: the session +s1+ of the user +alice+.
  def session_of_alice(transmitter)
    EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(transmitter.issuer, "alice"),
                                      session: EasySsf::Subjects.opaque("s1"))
  end

  def test_push_receiver_on_rack_handles_a_set_once_and_rejects_the_tokens_of_the_revoked_session
    transmitter = TestTransmitter.new
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => transmitter.issuer,
        "expected-audience" => EasySsf::Testing::AUDIENCE,
        "push" => { "expected-auth-header" => SECRET, "endpoint-path" => "/ssf/push" },
        "revocation" => { "ttl" => "1h" }
      }
    )
    audit = Audit.new
    receiver = EasySsf::Receiver.new(config, handlers: [EasySsf.for_event("CaepSessionRevoked", audit)],
                                             http_client: transmitter.client, logger: Logger.new(File::NULL))
    extract = method(:token_claims)
    app = ::Rack::Builder.app do
      use ::Rack::Lint
      map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) }
      map("/health") { run EasySsf::Rack.health_app(receiver) }
      map("/api") do
        use EasySsf::Rack::RevocationMiddleware, store: receiver.token_revocation_store, extract: extract
        run ORDERS
      end
    end
    client = ::Rack::MockRequest.new(app)
    revoked = { "HTTP_AUTHORIZATION" => "Bearer #{transmitter.access_token_for("alice", "s1", Time.now - 60)}" }
    other = { "HTTP_AUTHORIZATION" => "Bearer #{transmitter.access_token_for("alice", "s2", Time.now - 60)}" }

    assert_equal 200, client.get("/api/orders", revoked).status, "the session is not revoked yet"
    encoded_set = transmitter.set("CaepSessionRevoked", session_of_alice(transmitter))

    assert_equal 401, client.post("/ssf/push", input: encoded_set).status, "a transmitter without the header"
    assert_empty audit.events
    accepted = client.post("/ssf/push", input: encoded_set, **SET_HEADERS)

    assert_equal [202, ""], [accepted.status, accepted.body]
    assert_equal [%w[push s1]], audit.events
    # the transmitter delivers the SET again: accepted, and not handled a second time
    assert_equal 202, client.post("/ssf/push", input: encoded_set, **SET_HEADERS).status
    assert_equal 1, audit.events.size, "a duplicate"
    rejected = client.get("/api/orders", revoked)

    assert_equal 401, rejected.status
    assert_equal EasySsf::REVOKED_WWW_AUTHENTICATE, rejected.headers["www-authenticate"]
    assert_equal [200, '["order-1"]'], client.get("/api/orders", other).then { |r| [r.status, r.body] },
                 "another session of the same user"
    assert_equal 200, client.get("/api/orders").status, "no token: for the application to decide"
    health = client.get("/health")

    assert_equal [200, "healthy"], [health.status, JSON.parse(health.body)["status"]]
  end

  def test_polling_receiver_manages_its_stream_handles_and_acknowledges_a_set_and_deletes_the_stream_on_stop
    transmitter = TestTransmitter.new
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => transmitter.issuer,
        "delivery-method" => "poll",
        "oauth2" => {
          "token-uri" => transmitter.token_url, "client-id" => EasySsf::Testing::CLIENT_ID,
          "client-secret" => EasySsf::Testing::CLIENT_SECRET
        },
        "stream" => {
          "management" => "receiver", "events-requested" => ["CaepSessionRevoked"],
          "description" => "end to end", "delete-on-shutdown" => true
        },
        "poll" => { "interval" => "50ms" }
      }
    )
    audit = Audit.new
    receiver = EasySsf::Receiver.new(config, handlers: [audit], http_client: transmitter.client,
                                             logger: Logger.new(File::NULL))

    assert_empty transmitter.streams, "nothing is called before start"
    receiver.start
    begin
      registered = receiver.transmitters[0].stream
      eventually(what: "the stream") { !registered.configuration.nil? }
      stream = transmitter.streams.fetch(0)

      assert_equal registered.stream_id, stream["stream_id"]
      assert_equal EasySsf::POLL_URI, stream.dig("delivery", "method")
      assert_equal [EasySsf::EventTypes.resolve("CaepSessionRevoked")], stream["events_requested"]
      # the transmitter addresses its SETs to the audience of the stream, which the receiver learned
      claims = transmitter.set_claims("CaepSessionRevoked", session_of_alice(transmitter))
      claims["aud"] = registered.audience.fetch(0)
      transmitter.queue_set(transmitter.sign_set(claims))
      eventually(what: "the SET to be handled") { audit.events.size == 1 }
      eventually(what: "the acknowledgement") { transmitter.acknowledged_sets == [claims["jti"]] }

      assert_equal [%w[poll s1]], audit.events
      assert_equal 0, transmitter.queued_set_count
      assert_equal "healthy", receiver.health.to_mapping["status"]
    ensure
      receiver.stop
    end

    assert_empty transmitter.streams, "the stream is deleted when the receiver stops"
    assert_equal 1, audit.events.size
    polls = transmitter.poll_requests
    during(duration: 0.15, what: "no poll after stop") { transmitter.poll_requests == polls }
  end
end
