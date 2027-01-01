# frozen_string_literal: true

require "test_helper"

# The example transmitter with the receiver of easyssf as its receiver, in-process: the port of
# +test_example_transmitter.py+ of the Python example.
class ExampleTransmitterTest < Minitest::Test
  include Rack::Test::Methods
  include ExampleTransmitterTesting
  include EasySsf::Testing::Waiting

  ISSUER = "https://transmitter.example"

  attr_reader :app

  def setup
    @application = ExampleTransmitter.build(issuer: ISSUER, logger: NO_LOG)
    @app = @application.rack
    header "Host", "transmitter.example"
    env "rack.url_scheme", "https"
  end

  def teardown
    @application.transmitter.stop
  end

  def logout(body)
    post "/logout", JSON.generate(body), "CONTENT_TYPE" => "application/json"
    JSON.parse(last_response.body)
  end

  def receiver_config
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = ISSUER
    config.transmitter_access_token = ExampleTransmitter::DEFAULT_RECEIVER_TOKEN
    config.delivery_method = "poll"
    config.stream.management = EasySsf::STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.poll.interval = 0.05
    config
  end

  # what is refused

  def test_stream_management_needs_the_token_of_the_receiver_and_a_logout_a_user_and_a_session
    get "/streams"

    assert_equal 401, last_response.status
    get "/streams", {}, "HTTP_AUTHORIZATION" => "Bearer #{ExampleTransmitter::DEFAULT_RECEIVER_TOKEN}"

    assert_equal [200, []], [last_response.status, JSON.parse(last_response.body)]
    logout({ "user" => "alice" })

    assert_equal 400, last_response.status
    assert_empty @application.transmitter.outbox.all(ISSUER)
  end

  # what happens

  def test_metadata_and_keys_are_public
    get "/.well-known/ssf-configuration"

    assert_equal ISSUER, JSON.parse(last_response.body)["issuer"]
    get "/jwks"

    assert_equal(["example-1"], JSON.parse(last_response.body)["keys"].map { |key| key["kid"] })
  end

  def test_logout_is_published_as_a_session_revoked_event_and_reaches_the_receiver_once
    revoked = []
    verified = []
    receiver = EasySsf::Receiver.new(
      receiver_config, http_client: client_for(app), logger: NO_LOG,
                       handlers: [
                         EasySsf.for_events(EasySsf::Caep::Event) do |_event, context|
                           revoked << [context.subject.sub, context.subject.session_id]
                         end,
                         EasySsf.for_events(EasySsf::StreamEvent) { |event, _context| verified << event.event_type }
                       ]
    )
    registrar = receiver.transmitters[0].registrar
    receiver.run do
      eventually(what: "the stream") { registrar.state.equal?(EasySsf::StreamRegistrarState::REGISTERED) }
      # a new stream gets a verification event nobody asked for
      eventually(what: "the verification event") { verified == [EasySsf::EventTypes::SSF_STREAM_VERIFICATION] }
      published = logout({ "user" => "alice", "session" => "s1" })

      assert_equal 1, published["streams"]
      refute_nil published["txn"]
      eventually(what: "the session revoked event") { revoked == [%w[alice s1]] }
      # the request again is the same SET, which the outbox takes once
      again = logout({ "user" => "alice", "session" => "s1" })

      assert_equal({ "txn" => again["txn"], "streams" => 0, "duplicates" => 1 }, again)
    end

    assert_equal [%w[alice s1]], revoked
  end
end
