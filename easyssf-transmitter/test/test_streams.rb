# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The stream management API of the transmitter (SSF 1.0, section 8.1), through its endpoints:
# +tests/test_streams.py+ of the Python port, what must be refused first.
class TransmitterStreamsTest < Minitest::Test
  include TransmitterSupport

  PUSH = { "method" => EasySsf::PUSH_URI, "endpoint_url" => PUSH_URL }.freeze
  METADATA_URL = "https://idp.example/.well-known/ssf-configuration/t1"
  PREFLIGHT = { "origin" => "https://console.example", "access-control-request-method" => "GET",
                "access-control-request-headers" => "x-requested-with" }.freeze

  def setup
    @fixture = new_fixture
  end

  attr_reader :fixture

  def request(method, url, headers = {}, body = "")
    EndpointRequest.new(http_method: method, url: url, headers: headers, body: body)
  end

  # what must be refused

  def test_request_without_credentials_or_with_unknown_ones_is_answered_with_401 # rubocop:disable Naming/VariableNumber
    # RFC 6750, section 3.1: credentials that were presented are told the error code
    [[nil, "Bearer"], ["made-up", 'Bearer error="invalid_token"']].each do |token, challenge|
      response = fixture.call("GET", "/streams", token: token)

      assert_equal [401, challenge], [response.status, response.headers["WWW-Authenticate"]]
      assert_equal 401, fixture.call("POST", "/streams", {}, token: token).status
      assert_equal 401, fixture.call("POST", "/poll/x", {}, token: token).status
    end

    assert_empty fixture.transmitter.streams("receiver")
  end

  def test_receiver_with_read_access_may_read_and_poll_and_nothing_else
    # CAEP Interoperability Profile 1.0, section 2.7: ssf.read and ssf.manage
    [%w[POST /streams], %w[PATCH /streams], %w[PUT /streams], %w[DELETE /streams?stream_id=x], %w[POST /status],
     %w[POST /subjects/add], %w[POST /subjects/remove], %w[POST /verify]].each do |method, path|
      response = fixture.call(method, path, {}, token: READ_TOKEN)

      assert_equal 403, response.status, "#{method} #{path}"
      assert_equal 'Bearer error="insufficient_scope"', response.headers["WWW-Authenticate"]
    end

    assert_empty fixture.json("GET", "/streams", token: READ_TOKEN)
  end

  def test_stream_request_that_cannot_be_taken_is_refused_with_the_member_that_is_wrong
    [
      [{ "delivery" => "poll" }, "delivery"],
      [{ "delivery" => {} }, "delivery.method"],
      [{ "delivery" => { "method" => PUSH_URI } }, "delivery.endpoint_url"],
      [{ "delivery" => { "method" => PUSH_URI, "endpoint_url" => "/push" } }, "delivery.endpoint_url"],
      [{ "delivery" => { "method" => PUSH_URI, "endpoint_url" => "http://app.example/push" } },
       "delivery.endpoint_url"],
      [{ "delivery" => PUSH.merge("endpoint_url" => "https://app.example/a/../push") }, "delivery.endpoint_url"],
      [{ "delivery" => PUSH.merge("endpoint_url" => "https://user:pw@app.example/push") }, "delivery.endpoint_url"],
      [{ "delivery" => PUSH.merge("authorization_header" => 1) }, "delivery.authorization_header"],
      [{ "delivery" => { "method" => "urn:example:carrier-pigeon" } }, "delivery.method"],
      # the names of the drafts before SSF 1.0 are for receivers of the drafts
      [{ "delivery" => { "method" => LEGACY_POLL_URI } }, "delivery.method"],
      [{ "events_requested" => "CaepSessionRevoked" }, "events_requested"],
      [{ "description" => 1 }, "description"]
    ].each do |body, member|
      response = fixture.call("POST", "/streams", body)

      assert_equal 400, response.status, body.inspect
      error = JSON.parse(response.body)

      assert_equal "invalid_request", error["err"]
      assert_includes error["description"], member
      assert_empty fixture.transmitter.streams("receiver")
    end
  end

  def test_request_that_is_no_json_object_or_too_large_is_refused
    assert_equal 400, fixture.call("POST", "/streams", "{not json").status
    assert_equal 400, fixture.call("POST", "/streams", "[]").status
    assert_equal 413, fixture.call("POST", "/streams", "x" * ((256 * 1024) + 1)).status
  end

  def test_second_stream_of_a_receiver_is_refused_with_409 # rubocop:disable Naming/VariableNumber
    fixture.poll_stream

    assert_equal 409, fixture.call("POST", "/streams", {}).status
    assert_equal 1, fixture.transmitter.streams("receiver").length
    # another receiver has a stream of its own
    fixture.poll_stream(token: OTHER_TOKEN)
  end

  def test_stream_of_another_receiver_is_answered_like_one_that_does_not_exist
    stream_id = fixture.poll_stream
    subject = { "format" => "email", "email" => "a@b.example" }

    [
      ["GET", "/streams?stream_id=#{stream_id}", nil],
      ["PATCH", "/streams", { "stream_id" => stream_id, "description" => "taken over" }],
      ["PUT", "/streams", { "stream_id" => stream_id }],
      ["DELETE", "/streams?stream_id=#{stream_id}", nil],
      ["GET", "/status?stream_id=#{stream_id}", nil],
      ["POST", "/status", { "stream_id" => stream_id, "status" => "disabled" }],
      ["POST", "/subjects/add", { "stream_id" => stream_id, "subject" => subject }],
      ["POST", "/verify", { "stream_id" => stream_id }],
      ["POST", "/poll/#{stream_id}", {}]
    ].each do |method, path, body|
      assert_equal 404, fixture.call(method, path, body, token: OTHER_TOKEN).status, "#{method} #{path}"
    end

    assert_empty fixture.json("GET", "/streams", token: OTHER_TOKEN)
    assert_equal stream_id, fixture.json("GET", "/streams?stream_id=#{stream_id}")["stream_id"]
  end

  def test_members_the_transmitter_supplies_cannot_be_changed
    stream_id = fixture.poll_stream
    [["iss", "https://other.example"], %w[aud other], ["events_delivered", []]].each do |member, value|
      %w[PATCH PUT].each do |method|
        response = fixture.call(method, "/streams", { "stream_id" => stream_id, member => value })

        assert_equal 400, response.status, "#{method} #{member}"
        assert_includes JSON.parse(response.body)["description"], member
      end
    end
    # and are ignored when the stream is created
    other = fixture.create({ "iss" => "https://other.example", "aud" => "x" }, token: OTHER_TOKEN)

    assert_equal [ISSUER, ["other"]], other.values_at("iss", "aud")
  end

  def test_status_that_is_none_of_the_specification_and_unknown_streams_are_refused
    stream_id = fixture.poll_stream

    assert_equal 400, fixture.call("POST", "/status", { "stream_id" => stream_id, "status" => "suspended" }).status
    assert_equal 400, fixture.call("POST", "/status", { "status" => "paused" }).status
    assert_equal 404, fixture.call("GET", "/status?stream_id=unknown").status
    assert_equal 400, fixture.call("POST", "/subjects/add", { "stream_id" => stream_id, "subject" => "alice" }).status
    assert_equal 400, fixture.call("DELETE", "/streams").status
    assert_equal 404, fixture.call("GET", "/nothing").status
    assert_equal 405, fixture.call("DELETE", "/status").status
  end

  def test_verification_asked_for_too_soon_is_answered_with_429_and_retry_after
    # SSF 1.0, sections 8.1.1 and 8.1.4.2: min_verification_interval
    stream_id = fixture.poll_stream

    assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => "one" }).status
    fixture.clock.advance(20)
    too_soon = fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => "two" })

    assert_equal [429, "40"], [too_soon.status, too_soon.headers["Retry-After"]]
    fixture.clock.advance(41)

    assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => "three" }).status
    sets = fixture.poll(stream_id)["sets"]

    assert_equal 2, sets.length
    assert_equal(%w[one three], sets.values.map { |encoded| StreamEvent.in_token(token_of(encoded)).first.state })
  end

  def test_request_for_another_transmitter_is_answered_with_404 # rubocop:disable Naming/VariableNumber
    %w[https://idp.example/t2/streams https://idp.example/streams https://idp.example/t1x/jwks].each do |url|
      refute fixture.endpoints.handles?(url), url
      assert_equal 404, fixture.endpoints.handle(request("GET", url, { "authorization" => "Bearer #{TOKEN}" })).status
    end
  end

  # what a receiver does with its stream

  def test_metadata_and_keys_are_published_without_credentials
    response = fixture.call("GET", "", token: nil, url: METADATA_URL)

    assert_equal [200, "application/json"], [response.status, response.headers["Content-Type"]]
    metadata = TransmitterMetadata.parse(JSON.parse(response.body))

    assert_equal [ISSUER, "#{ISSUER}/streams"], [metadata.issuer, metadata.configuration_endpoint]
    # without the colon of the examples of the specification, which some clients percent-encode
    assert_equal ["#{ISSUER}/subjects/add", "#{ISSUER}/subjects/remove"],
                 [metadata.add_subject_endpoint, metadata.remove_subject_endpoint]
    keys = fixture.json("GET", "/jwks", token: nil)

    refute_nil keys["keys"][0]["kid"]
    refute keys["keys"][0].key?("d"), "the private key is not published"
    assert_equal 405, fixture.call("POST", "/jwks", token: nil).status
  end

  def test_receiver_creates_reads_updates_replaces_and_deletes_its_stream
    created = fixture.create(
      { "delivery" => PUSH.merge("authorization_header" => "Bearer push-secret"),
        "events_requested" => ["CaepSessionRevoked", "https://example.com/unknown"], "description" => "first" }
    )
    stream = StreamConfiguration.new(created)
    stream_id = stream.stream_id

    assert_equal [ISSUER, ["receiver"]], [stream.issuer, stream.audience]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE], stream.events_supported
    assert_equal [EventTypes::CAEP_SESSION_REVOKED, "https://example.com/unknown"], stream.events_requested
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream.events_delivered
    assert_equal 60, stream.min_verification_interval
    # the header is a secret of the receiver: used for the pushes, not returned
    assert_equal PUSH, created["delivery"]
    assert_equal created, fixture.json("GET", "/streams?stream_id=#{stream_id}")
    assert_equal [created], fixture.json("GET", "/streams")
    updated = fixture.json("PATCH", "/streams", { "stream_id" => stream_id, "description" => "second" })

    assert_equal ["second", PUSH], updated.values_at("description", "delivery")
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], updated["events_delivered"], "what was not named stays"
    kept = fixture.transmitter.stream_store.find(ISSUER, stream_id)

    assert_equal "Bearer push-secret", kept.request.delivery.authorization_header, "the header survives an update"
    replaced = fixture.json("PUT", "/streams", { "stream_id" => stream_id, "delivery" => { "method" => POLL_URI },
                                                 "events_requested" => EVENTS })

    assert_equal({ "method" => POLL_URI, "endpoint_url" => "#{ISSUER}/poll/#{stream_id}" }, replaced["delivery"])
    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE], replaced["events_delivered"]
    refute replaced.key?("description"), "a replace keeps nothing that it does not name"
    assert_equal 204, fixture.call("DELETE", "/streams?stream_id=#{stream_id}").status
    assert_equal 404, fixture.call("GET", "/streams?stream_id=#{stream_id}").status
    assert_empty fixture.json("GET", "/streams")
  end

  def test_stream_without_a_request_is_polled_and_delivers_what_is_supported
    created = fixture.create({})

    assert_equal POLL_URI, created["delivery"]["method"]
    assert_equal "#{ISSUER}/poll/#{created["stream_id"]}", created["delivery"]["endpoint_url"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE], created["events_delivered"]
    refute created.key?("events_requested")
  end

  def test_receiver_reads_and_sets_the_status_of_its_stream
    stream_id = fixture.poll_stream

    assert_equal({ "stream_id" => stream_id, "status" => "enabled" },
                 fixture.json("GET", "/status?stream_id=#{stream_id}"))
    paused = fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => "paused", "reason" => "busy" })

    assert_equal({ "stream_id" => stream_id, "status" => "paused", "reason" => "busy" }, paused)
    refute_nil fixture.json("GET", "/status?stream_id=#{stream_id}", token: READ_TOKEN, status: 404)
    assert_equal "paused", fixture.json("GET", "/status?stream_id=#{stream_id}")["status"]
  end

  def test_receiver_gets_a_stream_that_is_pushed_to_and_one_it_polls_where_the_transmitter_says_so
    @fixture = new_fixture(stream_per_delivery_method: true)
    pushed = fixture.create({ "delivery" => PUSH, "events_requested" => ["CaepSessionRevoked"] })
    polled = fixture.create({ "delivery" => { "method" => POLL_URI } })

    assert_equal [EventTypes::CAEP_SESSION_REVOKED], pushed["events_delivered"]
    # an event type both delivered would reach the receiver twice
    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], polled["events_delivered"]
    assert_equal 409, fixture.call("POST", "/streams", { "delivery" => { "method" => POLL_URI } }).status
    assert_equal 409, fixture.call("POST", "/streams", { "delivery" => PUSH }).status
  end

  def test_subject_endpoints_are_gone_where_receivers_do_not_manage_subjects
    @fixture = new_fixture(subject_management_enabled: false)
    stream_id = fixture.poll_stream
    body = { "stream_id" => stream_id, "subject" => { "format" => "email", "email" => "alice@example.com" } }

    assert_equal 404, fixture.call("POST", "/subjects/add", body).status
    assert_equal 404, fixture.call("POST", "/subjects/remove", body).status
  end

  def test_request_goes_to_the_transmitter_whose_issuer_its_url_is_below
    tenants = %w[t1 t1/eu t2].to_h do |name|
      [name, Transmitter.new(Settings.new("https://idp.example/#{name}"), signer, pusher: ScriptedPusher.new)]
    end
    endpoints = Endpoints.new(
      tenants.values,
      ReceiverAuthenticator.any_of(
        FixedTokenAuthenticator.new("app", "token-1", issuer: "https://idp.example/t1"),
        FixedTokenAuthenticator.new("app", "token-2", issuer: "https://idp.example/t2")
      ), logger: quiet
    )
    call = lambda do |method, url, token|
      endpoints.handle(request(method, url, { "authorization" => "Bearer #{token}" }, "{}")).status
    end

    assert_equal 201, call.call("POST", "https://idp.example/t1/streams", "token-1")
    assert_equal 1, tenants["t1"].streams("app").length
    assert_empty tenants["t2"].streams("app")
    # a token for one tenant is not a token for another
    assert_equal 401, call.call("GET", "https://idp.example/t2/streams", "token-1")
    assert_equal 401, call.call("GET", "https://idp.example/t1/eu/streams", "token-1"), "a transmitter of its own"
    assert_equal 200, call.call("GET", "https://idp.example/t2/streams", "token-2")
    metadata = endpoints.handle(request("GET", "https://idp.example/.well-known/ssf-configuration/t1/eu"))

    assert_equal "https://idp.example/t1/eu", JSON.parse(metadata.body)["issuer"]
  end

  # -- another origin (CORS) ------------------------------------------------------------------------

  def test_endpoints_that_need_credentials_permit_no_other_origin
    stream_id = fixture.create({ "delivery" => { "method" => POLL_URI } })["stream_id"]
    %W[/streams /status /verify /subjects/add /subjects/remove /poll/#{stream_id}].each do |path|
      preflight = fixture.endpoints.handle(request("OPTIONS", "#{ISSUER}#{path}", PREFLIGHT))

      assert_includes [401, 405], preflight.status, path
      assert_empty(preflight.headers.keys.select { |name| name.downcase.start_with?("access-control-") }, path)
      refute fixture.endpoints.permits_cross_origin?("#{ISSUER}#{path}")
    end
    read = fixture.call("GET", "/streams")

    assert_equal 200, read.status
    refute read.headers.key?("Access-Control-Allow-Origin")
    refute fixture.endpoints.permits_cross_origin?("https://idp.example/other/jwks")
    refute fixture.endpoints.permits_cross_origin?("/t1/jwks")
  end

  def test_metadata_and_keys_are_not_read_from_another_origin_when_that_is_turned_off
    endpoints = Endpoints.new(fixture.transmitter, FixedTokenAuthenticator.new("receiver", "t"), cors_enabled: false)
    [METADATA_URL, "#{ISSUER}/jwks"].each do |url|
      refute endpoints.permits_cross_origin?(url)
      preflight = endpoints.handle(request("OPTIONS", url, PREFLIGHT))

      assert_equal 405, preflight.status
      refute preflight.headers.key?("Access-Control-Allow-Origin")
      read = endpoints.handle(request("GET", url))

      assert_equal 200, read.status
      refute read.headers.key?("Access-Control-Allow-Origin")
    end
  end

  def test_metadata_and_keys_are_read_from_any_origin
    [METADATA_URL, "#{ISSUER}/jwks"].each do |url|
      assert fixture.endpoints.permits_cross_origin?(url)
      read = fixture.endpoints.handle(request("GET", url))

      assert_equal [200, "*"], [read.status, read.headers["Access-Control-Allow-Origin"]]
      refute read.headers.key?("Access-Control-Allow-Credentials")
      preflight = fixture.endpoints.handle(request("OPTIONS", url, PREFLIGHT))

      assert_equal [204, ""], [preflight.status, preflight.body]
      assert_equal(
        { "Access-Control-Allow-Origin" => "*", "Access-Control-Allow-Methods" => "GET",
          "Access-Control-Allow-Headers" => "x-requested-with", "Vary" => "Access-Control-Request-Headers",
          "Access-Control-Max-Age" => "86400" }, preflight.headers
      )
      # OPTIONS that is no preflight request is a method the document does not have
      assert_equal 405, fixture.endpoints.handle(request("OPTIONS", url)).status
      without_method = { "origin" => "https://console.example" }

      assert_equal 405, fixture.endpoints.handle(request("OPTIONS", url, without_method)).status
    end
  end

  # two streams of one receiver share the event types

  def test_stream_that_is_deleted_leaves_its_event_types_to_the_other_stream_of_its_receiver
    @fixture = new_fixture(stream_per_delivery_method: true)
    pushed = fixture.create({ "delivery" => PUSH, "events_requested" => ["CaepSessionRevoked"] })
    polled = fixture.create({ "delivery" => { "method" => POLL_URI } })

    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], polled["events_delivered"]
    assert_equal 204, fixture.call("DELETE", "/streams?stream_id=#{pushed["stream_id"]}").status
    # the one that is left asked for everything, and nobody else delivers it now
    left = fixture.json("GET", "/streams?stream_id=#{polled["stream_id"]}")

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE], left["events_delivered"]
  end

  def test_stream_takes_the_event_types_it_asks_for_anew_from_the_other_stream_of_its_receiver
    @fixture = new_fixture(stream_per_delivery_method: true)
    pushed = fixture.create({ "delivery" => PUSH, "events_requested" => ["CaepSessionRevoked"] })
    polled = fixture.create({ "delivery" => { "method" => POLL_URI }, "events_requested" => EVENTS })

    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], polled["events_delivered"]
    # a change that asks for nothing new takes nothing: what the other delivers stays there
    same = fixture.json("PATCH", "/streams", { "stream_id" => polled["stream_id"], "description" => "same" })

    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], same["events_delivered"]
    # the pushed stream asks for the other event type as well, and gets it
    changed = fixture.json("PATCH", "/streams", { "stream_id" => pushed["stream_id"], "events_requested" => EVENTS })

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_CREDENTIAL_CHANGE], changed["events_delivered"]
    other = fixture.json("GET", "/streams?stream_id=#{polled["stream_id"]}")

    assert_empty other["events_delivered"], "no event type reaches the receiver twice"
    # and gives back what it asks for no more
    fewer = fixture.json("PATCH", "/streams",
                         { "stream_id" => pushed["stream_id"], "events_requested" => ["CaepCredentialChange"] })

    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], fewer["events_delivered"]
    other = fixture.json("GET", "/streams?stream_id=#{polled["stream_id"]}")

    assert_equal [EventTypes::CAEP_SESSION_REVOKED], other["events_delivered"]
  end

  # Ruby only: the endpoints as a Rack application
  def test_rack_application_serves_the_endpoints
    app = Transmitting.rack_app(fixture.endpoints)
    env = lambda do |method, path, body = "", headers = {}|
      { "REQUEST_METHOD" => method, "rack.url_scheme" => "https", "HTTP_HOST" => "idp.example", "SCRIPT_NAME" => "",
        "PATH_INFO" => path.split("?").first, "QUERY_STRING" => path.split("?", 2)[1].to_s,
        "rack.input" => StringIO.new(body), "CONTENT_TYPE" => "application/json" }.merge(headers)
    end
    status, headers, body = app.call(env.call("GET", "/.well-known/ssf-configuration/t1"))

    assert_equal [200, "application/json", "*"],
                 [status, headers["content-type"], headers["access-control-allow-origin"]]
    assert_equal ISSUER, JSON.parse(body.join)["issuer"]
    assert_equal 401, app.call(env.call("GET", "/t1/streams")).first
    authorized = { "HTTP_AUTHORIZATION" => "Bearer #{TOKEN}" }
    status, _, body = app.call(env.call("POST", "/t1/streams", "{}", authorized))

    assert_equal 201, status
    stream_id = JSON.parse(body.join)["stream_id"]
    status, _, body = app.call(env.call("GET", "/t1/status?stream_id=#{stream_id}", "", authorized))

    assert_equal [200, "enabled"], [status, JSON.parse(body.join)["status"]]
    assert_equal 404, app.call(env.call("GET", "/elsewhere")).first
    assert_equal 413, app.call(env.call("POST", "/t1/streams", "x" * ((256 * 1024) + 2), authorized)).first
  end
end
