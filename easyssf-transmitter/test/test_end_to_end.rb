# frozen_string_literal: true

require "test_helper"
require "stringio"
require "transmitter_support"
require "easy_ssf/receiver"
require "easy_ssf/rack"

# The receiver of easyssf against the transmitter, over HTTP in-process: what the proof of
# concept is for. +tests/test_end_to_end.py+ of the Python port.
#
# The client is the in-process one of +easyssf-test+ with an interceptor that routes by host:
# <tt>idp.example</tt> to the endpoints of the transmitter, <tt>app.example</tt> to the push
# endpoints of the receiver as a Rack application.
class TransmitterEndToEndTest < Minitest::Test
  include EasySsf
  include EasySsf::Transmitting
  include EasySsf::Testing::Waiting

  ISSUER = "https://idp.example/tenants/t1"
  TOKEN = "receiver-token"
  ALICE = EasySsf::Subjects.iss_sub(ISSUER, "alice").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", { "reason_admin" => { "en" => "Logged out" } })

  def quiet
    Logger.new(File::NULL)
  end

  def signer
    key = EasySsf::Testing.shared_key
    Signing::Signer.new(key.key, key_id: key.key_id)
  end

  def receiver_config(delivery)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = ISSUER
    config.transmitter_access_token = TOKEN
    config.delivery_method = delivery
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.poll.interval = 0.05
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    config.push.expected_auth_header = "Bearer push-secret"
    config
  end

  # A client that answers a request for a host with the application of that host: an Endpoints
  # object of the transmitter, or a Rack application.
  def client_for(apps)
    EasySsf::Testing.client_for do |request|
      app = apps[request.url.host]
      raise Faraday::ConnectionFailed, "no route to host" if app.nil?

      app.is_a?(Endpoints) ? of_the_transmitter(app, request) : of_rack(app, request)
    end
  end

  def of_the_transmitter(endpoints, request)
    response = endpoints.handle(
      EndpointRequest.new(http_method: request.http_method, url: request.url.to_s, headers: request.headers,
                          body: request.body)
    )
    [response.status, response.headers, response.body]
  end

  def of_rack(app, request)
    env = { "REQUEST_METHOD" => request.http_method.to_s.upcase, "PATH_INFO" => request.url.path,
            "SCRIPT_NAME" => "", "QUERY_STRING" => request.url.query.to_s, "rack.url_scheme" => request.url.scheme,
            "HTTP_HOST" => request.url.host, "rack.input" => StringIO.new(request.body.to_s),
            "CONTENT_LENGTH" => request.body.to_s.bytesize.to_s }
    request.headers.each do |name, value|
      key = name.upcase.tr("-", "_")
      env[%w[CONTENT_TYPE CONTENT_LENGTH].include?(key) ? key : "HTTP_#{key}"] = value
    end
    status, headers, body = app.call(env)
    [status, headers, body.to_a.join]
  end

  def registered(receiver)
    registrar = receiver.transmitters[0].registrar
    eventually(timeout: 5, what: "the stream") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }
  end

  def test_receiver_registers_its_stream_at_the_transmitter_and_polls_what_is_published
    transmitter = Transmitter.new(Settings.new(ISSUER), signer, pusher: HttpSetPusher.new(Faraday.new), logger: quiet)
    endpoints = Endpoints.new(transmitter, FixedTokenAuthenticator.new("app", TOKEN), logger: quiet)
    client = client_for({ "idp.example" => endpoints })
    handled = Queue.new
    verified = Queue.new
    receiver = Receiver.new(
      receiver_config("poll"), http_client: client, logger: quiet,
                               handlers: [
                                 EasySsf.for_events(Caep::Event) do |event, context|
                                   handled << [event.alias_name, context.subject.sub]
                                 end,
                                 EasySsf.for_events(StreamEvent) { |event, _| verified << event.state }
                               ]
    )
    receiver.run do
      registered(receiver)
      streams = transmitter.stream_store.all(ISSUER)

      assert_equal 1, streams.length
      assert_equal ["app", [EventTypes::CAEP_SESSION_REVOKED]], [streams[0].receiver, streams[0].events_delivered]
      # the audience of the stream is the one the receiver expects of the SETs
      subject = Subjects.complex_subject(user: ALICE, session: Subjects.opaque("s1"))
      queued = transmitter.publish(SESSION_REVOKED, subject).queued

      assert_equal 1, queued.length
      assert_equal %w[CaepSessionRevoked alice], handled.pop(timeout: 5)
      eventually(timeout: 5, what: "the acknowledgement") do
        transmitter.outbox.find(ISSUER, *queued[0])&.status.equal?(EntryStatus::DELIVERED)
      end
      # the receiver asks for a verification, and the event with its state arrives
      configured = receiver.transmitters[0]
      state = configured.verification.request_verification(configured.stream_client, streams[0].stream_id)

      assert_equal state, verified.pop(timeout: 5)
      # an event the stream does not deliver reaches nobody
      assert_empty transmitter.publish(Caep::Event.of("CaepCredentialChange"), ALICE).queued
    end
    transmitter.stop
  end

  def test_transmitter_pushes_to_the_endpoint_of_the_receiver_and_gives_up_a_set_the_receiver_refuses
    apps = {}
    client = client_for(apps)
    transmitter = Transmitter.new(Settings.new(ISSUER), signer, http_client: client, logger: quiet,
                                                                outbox_settings: OutboxSettings.new(interval: 0.05))
    endpoints = Endpoints.new(transmitter, FixedTokenAuthenticator.new("app", TOKEN), logger: quiet)
    handled = Queue.new
    receiver = Receiver.new(receiver_config("push"), http_client: client, logger: quiet,
                                                     handlers: [->(context) { handled << context.event_token.jti }])
    apps["idp.example"] = endpoints
    apps["app.example"] = EasySsf::Rack.push_endpoints_app(receiver.push_endpoints)
    transmitter.start
    receiver.run do
      registered(receiver)
      stream = transmitter.stream_store.all(ISSUER).first

      assert_predicate stream, :push?
      assert_equal "Bearer push-secret", stream.request.delivery.authorization_header
      queued = transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key: "logout-1").queued.first

      assert_equal queued[1], handled.pop(timeout: 5)
      eventually(timeout: 5, what: "the push to be recorded") do
        transmitter.outbox.find(ISSUER, *queued)&.status.equal?(EntryStatus::DELIVERED)
      end
      # published again under its key: nothing is signed, nothing is pushed
      assert_empty transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key: "logout-1").queued
      # a SET the receiver refuses (RFC 8935, section 2.3) is given up: here one whose
      # Authorization header the receiver does not expect any more
      entry = transmitter.outbox.find(ISSUER, *queued)
      pusher = HttpSetPusher.new(client)
      refused = pusher.push("https://app.example/ssf/push", "Bearer wrong", entry.encoded_set)

      assert_same PushOutcome::FAILED, refused.outcome
      assert_equal "401", refused.error[0, 3]
      malformed = pusher.push("https://app.example/ssf/push", "Bearer push-secret", "not-a-set")

      assert_same PushOutcome::REFUSED, malformed.outcome
      assert_equal "400", malformed.error[0, 3]
      unreachable = pusher.push("https://nowhere.example/push", nil, entry.encoded_set)

      assert_equal [PushOutcome::FAILED, "Faraday::ConnectionFailed"], [unreachable.outcome, unreachable.error]
    end
    transmitter.stop
  end

  # A pusher over a Faraday::Connection that answers as the block says.
  def pusher_answering(&)
    HttpSetPusher.new(Faraday.new { |builder| builder.adapter(:test, &) })
  end

  def test_receiver_that_asks_to_wait_is_told_apart_from_one_that_fails
    content_types = []
    pusher = pusher_answering do |stub|
      stub.post("/busy") { [429, { "Retry-After" => "7" }, ""] }
      stub.post("/long") { [503, { "Retry-After" => "86400" }, ""] }
      stub.post("/date") { [503, { "Retry-After" => "Wed, 21 Oct 2026 07:28:00 GMT" }, ""] }
      stub.post("/moved") { [307, { "Location" => "https://elsewhere.example/push" }, ""] }
      stub.post("/push") do |env|
        content_types << env.request_headers["Content-Type"]
        [202, {}, ""]
      end
    end
    busy = pusher.push("https://app.example/busy", nil, "a.b.c")

    assert_equal [PushOutcome::RETRY_AFTER, 7], [busy.outcome, busy.retry_after]
    # capped at an hour
    assert_equal 3600, pusher.push("https://app.example/long", nil, "a.b.c").retry_after
    assert_same PushOutcome::FAILED, pusher.push("https://app.example/date", nil, "a.b.c").outcome
    # a redirect is not followed: the endpoint is the one the receiver named
    assert_same PushOutcome::FAILED, pusher.push("https://app.example/moved", nil, "a.b.c").outcome
    assert_same PushOutcome::DELIVERED, pusher.push("https://app.example/push", nil, "a.b.c").outcome
    assert_equal ["application/secevent+jwt"], content_types
  end

  def test_failed_push_keeps_no_text_of_the_receiver_or_of_the_http_client
    # the description of a refusal is text of the receiver and may quote the push endpoint with
    # its query; so may the message of an HTTP client. Both end up with the entry of the outbox
    pusher = pusher_answering do |stub|
      stub.post("/refused") do |env|
        [400, {}, JSON.generate({ "err" => "invalid_key", "description" => "refused at #{env.url}" })]
      end
      stub.post("/echo") { [400, {}, JSON.generate({ "err" => "Bearer-s3cr3t", "description" => "s3cr3t" })] }
      stub.post("/html") { [502, {}, "<html>upstream https://app.example/html?token=s3cr3t</html>"] }
      stub.post("/unchecked") { |env| raise "could not call #{env.url}" }
      stub.post("/down") { |env| raise Faraday::ConnectionFailed, "could not reach #{env.url}" }
    end
    refused = pusher.push("https://app.example/refused?token=s3cr3t", "Bearer s3cr3t", "a.b.c")

    assert_equal [PushOutcome::REFUSED, "400 invalid_key"], [refused.outcome, refused.error]
    # a code that is none of the known ones is not kept either
    echo = pusher.push("https://app.example/echo?token=s3cr3t", nil, "a.b.c")

    assert_equal [PushOutcome::REFUSED, "400 invalid_request"], [echo.outcome, echo.error]
    html = pusher.push("https://app.example/html?token=s3cr3t", nil, "a.b.c")

    assert_equal [PushOutcome::FAILED, "502"], [html.outcome, html.error]
    # an exception of the HTTP client, also one that is no Faraday::Error, is a push that failed
    unreachable = pusher.push("https://app.example/down?token=s3cr3t", nil, "a.b.c")

    assert_equal [PushOutcome::FAILED, "Faraday::ConnectionFailed"], [unreachable.outcome, unreachable.error]
    unchecked = pusher.push("https://app.example/unchecked?token=s3cr3t", nil, "a.b.c")

    assert_equal [PushOutcome::FAILED, "RuntimeError"], [unchecked.outcome, unchecked.error]
  end
end
