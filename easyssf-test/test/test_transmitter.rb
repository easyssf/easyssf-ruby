# frozen_string_literal: true

require "test_helper"
require "easy_ssf/testing"

class TestTransmitterTest < Minitest::Test
  T = EasySsf::Testing
  TestTransmitter = T::TestTransmitter
  MetadataLocation = T::MetadataLocation
  EventTypes = EasySsf::EventTypes
  StreamConfiguration = EasySsf::StreamConfiguration
  Subjects = EasySsf::Subjects
  PUSH_URI = EasySsf::PUSH_URI
  POLL_URI = EasySsf::POLL_URI
  ACCESS_TOKEN = T::ACCESS_TOKEN
  CLIENT_ID = T::CLIENT_ID
  CLIENT_SECRET = T::CLIENT_SECRET

  AUTH = { "Authorization" => "Bearer #{ACCESS_TOKEN}" }.freeze
  CREDENTIALS = [CLIENT_ID, CLIENT_SECRET].freeze
  CLIENT_CREDENTIALS = { "grant_type" => "client_credentials" }.freeze

  def setup
    @transmitter = TestTransmitter.new
  end

  attr_reader :transmitter

  # -- documents -------------------------------------------------------------------------------------

  def test_publishes_metadata_at_the_ssf_location_by_default
    assert_equal "https://transmitter.example/realms/test", transmitter.issuer
    assert_equal "transmitter.example", transmitter.host
    response = get("https://transmitter.example/.well-known/ssf-configuration/realms/test")

    assert_equal 200, response.status
    assert_equal "application/json", response.headers["Content-Type"]
    assert_equal "application/json", response.headers["content-type"]
    metadata = json(response)

    assert_equal transmitter.issuer, metadata["issuer"]
    assert_equal transmitter.jwks_url, metadata["jwks_uri"]
    assert_equal "#{transmitter.issuer}/protocol/openid-connect/certs", transmitter.jwks_url
    assert_equal "1_0", metadata["spec_version"]
    assert_equal [PUSH_URI, POLL_URI], metadata["delivery_methods_supported"]
    assert_equal "#{transmitter.issuer}/ssf/streams", metadata["configuration_endpoint"]
    assert_equal "#{transmitter.issuer}/ssf/status", metadata["status_endpoint"]
    assert_equal "#{transmitter.issuer}/ssf/verify", metadata["verification_endpoint"]
    assert_equal "#{transmitter.issuer}/ssf/subjects:add", metadata["add_subject_endpoint"]
    assert_equal "#{transmitter.issuer}/ssf/subjects:remove", metadata["remove_subject_endpoint"]
    # under the realm, an unauthenticated request is answered with 401 before anything else, as in Go
    oidc = get("#{transmitter.issuer}/.well-known/ssf-configuration")

    assert_equal 401, oidc.status
    assert_equal 2, transmitter.requests
  end

  def test_publishes_metadata_at_the_oidc_location_or_nowhere
    oidc = TestTransmitter.with_metadata(MetadataLocation::OIDC_STYLE, host: "oidc.example")

    assert_equal "https://oidc.example/realms/test", oidc.issuer
    assert_equal 200, oidc.client.get("#{oidc.issuer}/.well-known/ssf-configuration").status
    assert_equal 404, oidc.client.get("https://oidc.example/.well-known/ssf-configuration/realms/test").status
    none = TestTransmitter.new(location: MetadataLocation::NONE, host: "none.example")

    assert_equal 401, none.client.get("#{none.issuer}/.well-known/ssf-configuration").status
    assert_equal 404, none.client.get("https://none.example/.well-known/ssf-configuration/realms/test").status
    # the JWK Set is published regardless
    assert_equal 200, none.client.get(none.jwks_url).status
    none.publish_metadata(MetadataLocation::SSF)

    assert_equal 200, none.client.get("https://none.example/.well-known/ssf-configuration/realms/test").status
    assert_equal 401, none.client.get("#{none.issuer}/.well-known/ssf-configuration").status
    # Ruby only: a location is named by a Symbol as well
    none.publish_metadata(:oidc_style)

    assert_equal 200, none.client.get("#{none.issuer}/.well-known/ssf-configuration", nil, AUTH).status
    assert_raises(ArgumentError) { TestTransmitter.new(location: :elsewhere) }
  end

  def test_serves_the_jwk_set_and_replaces_it
    response = get(transmitter.jwks_url)

    assert_equal 200, response.status
    keys = json(response)["keys"]

    assert_equal 1, keys.length
    assert_equal "test-key", keys[0]["kid"]
    assert_equal "sig", keys[0]["use"]
    refute_includes keys[0], "d"
    other = T.generate_key(2048, "other")
    transmitter.publish_jwks(transmitter.key, other)

    assert_equal(%w[test-key other], json(get(transmitter.jwks_url))["keys"].map { |key| key["kid"] })
    transmitter.publish_jwks

    assert_equal({ "keys" => [] }, json(get(transmitter.jwks_url)))
  end

  def test_publishes_and_removes_documents_and_serves_them_while_unavailable
    # Python also asks for issuer + "/../custom.json", which httpx normalizes; Faraday does not
    transmitter.publish_document("/custom.json", '{"custom": true}')

    assert_equal({ "custom" => true }, json(get("https://transmitter.example/custom.json")))
    transmitter.set_available(false)

    assert_equal 200, get("https://transmitter.example/custom.json").status
    assert_equal 200, get(transmitter.jwks_url).status
    transmitter.remove_document("/custom.json")

    assert_equal 404, get("https://transmitter.example/custom.json").status
    transmitter.remove_document("/never-published")
  end

  # -- the token endpoint ----------------------------------------------------------------------------

  def test_token_endpoint_accepts_basic_and_post_credentials
    assert_equal "#{transmitter.issuer}/protocol/openid-connect/token", transmitter.token_url
    basic = post(transmitter.token_url, form: CLIENT_CREDENTIALS, basic: CREDENTIALS)

    assert_equal 200, basic.status
    assert_equal({ "access_token" => ACCESS_TOKEN, "token_type" => "Bearer", "expires_in" => 300 }, json(basic))
    credentials = { "client_id" => CLIENT_ID, "client_secret" => CLIENT_SECRET }
    in_body = post(transmitter.token_url, form: CLIENT_CREDENTIALS.merge(credentials))

    assert_equal 200, in_body.status
    assert_equal ACCESS_TOKEN, json(in_body)["access_token"]
    # /token next to the transmitter, as the conformance suite has it
    short = post("#{transmitter.issuer}/token", form: CLIENT_CREDENTIALS, basic: CREDENTIALS)

    assert_equal 200, short.status
    assert_equal 3, transmitter.token_requests
  end

  def test_token_endpoint_refuses_wrong_credentials_and_grants
    wrong_secret = post(transmitter.token_url, form: CLIENT_CREDENTIALS, basic: [CLIENT_ID, "nope"])

    assert_equal 401, wrong_secret.status
    assert_equal({ "error" => "invalid_client", "error_description" => "The client secret is missing or wrong" },
                 json(wrong_secret))
    wrong_grant = post(transmitter.token_url, form: { "grant_type" => "password" }, basic: CREDENTIALS)

    assert_equal 400, wrong_grant.status
    assert_equal({ "error" => "unsupported_grant_type" }, json(wrong_grant))
    assert_equal 401, post(transmitter.token_url, form: CLIENT_CREDENTIALS).status
    garbage = post(transmitter.token_url, form: CLIENT_CREDENTIALS, headers: { "Authorization" => "Basic %%%" })

    assert_equal 401, garbage.status
    assert_equal 0, transmitter.token_requests
  end

  def test_expired_access_tokens_are_refused_and_a_new_one_is_issued
    assert_equal 200, get("#{transmitter.issuer}/ssf/streams", headers: AUTH).status
    transmitter.expire_access_tokens

    assert_equal 401, get("#{transmitter.issuer}/ssf/streams", headers: AUTH).status
    assert_equal 401, get("#{transmitter.issuer}/ssf/streams").status
    token = json(post(transmitter.token_url, form: CLIENT_CREDENTIALS, basic: CREDENTIALS))["access_token"]

    refute_equal ACCESS_TOKEN, token
    assert token.start_with?("#{ACCESS_TOKEN}-")
    response = get("#{transmitter.issuer}/ssf/streams", headers: { "Authorization" => "Bearer #{token}" })

    assert_equal 200, response.status
  end

  def test_unavailable_transmitter_answers_503_for_every_endpoint
    transmitter.set_available(false)

    assert_equal 503, post(transmitter.token_url, form: {}).status
    assert_equal 503, get("#{transmitter.issuer}/ssf/streams", headers: AUTH).status
    assert_equal 503, post(transmitter.poll_url, json: {}, headers: AUTH).status
    assert_equal 0, transmitter.poll_requests
    transmitter.set_available(true)

    assert_equal 200, get("#{transmitter.issuer}/ssf/streams", headers: AUTH).status
  end

  def test_unknown_endpoints_are_not_found
    assert_equal 404, get("https://transmitter.example/realms/other/ssf/streams").status
    assert_equal 404, get("#{transmitter.issuer}/ssf/nothing", headers: AUTH).status
    assert_equal 405, call(:head, "#{transmitter.issuer}/ssf/streams", headers: AUTH).status
  end

  # -- stream management -----------------------------------------------------------------------------

  def test_creates_gets_lists_updates_and_deletes_the_stream
    streams = "#{transmitter.issuer}/ssf/streams"
    request = StreamConfiguration.push(
      "https://app.example/ssf/push",
      authorization_header: "Bearer secret", events_requested: ["CaepSessionRevoked"], description: "the app"
    ).claims
    created = post(streams, json: request, headers: AUTH)

    assert_equal 201, created.status
    stream = json(created)
    stream_id = stream["stream_id"]

    refute_empty stream_id
    assert_equal transmitter.issuer, stream["iss"]
    assert_equal ["#{CLIENT_ID}/#{stream_id}"], stream["aud"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream["events_requested"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream["events_delivered"]
    assert_equal({ "method" => PUSH_URI, "endpoint_url" => "https://app.example/ssf/push" }, stream["delivery"])
    assert_equal "the app", stream["description"]
    assert_equal [stream], transmitter.streams

    listed = get(streams, headers: AUTH)

    assert_equal 200, listed.status
    assert_equal [stream], json(listed)
    got = get(streams, params: { "stream_id" => stream_id }, headers: AUTH)

    assert_equal 200, got.status
    assert_equal stream, json(got)
    assert_equal 404, get(streams, params: { "stream_id" => "other" }, headers: AUTH).status

    update = { "stream_id" => stream_id, "events_requested" => [EventTypes::CAEP_CREDENTIAL_CHANGE] }
    updated = call(:patch, streams, json: update, headers: AUTH)

    assert_equal 200, updated.status
    assert_equal stream_id, json(updated)["stream_id"]
    assert_equal [EventTypes::CAEP_CREDENTIAL_CHANGE], json(updated)["events_delivered"]
    assert_equal "the app", json(updated)["description"]
    assert_equal 1, transmitter.streams.length
    put = call(:put, streams, json: { "stream_id" => stream_id, "description" => "renamed" }, headers: AUTH)

    assert_equal 200, put.status
    assert_equal "renamed", json(put)["description"]
    assert_equal 404, call(:patch, streams, json: { "stream_id" => "other" }, headers: AUTH).status

    assert_equal 404, call(:delete, streams, params: { "stream_id" => "other" }, headers: AUTH).status
    deleted = call(:delete, streams, params: { "stream_id" => stream_id }, headers: AUTH)

    assert_equal 204, deleted.status
    assert_empty transmitter.streams
  end

  def test_allows_one_stream_per_receiver_like_keycloak
    streams = "#{transmitter.issuer}/ssf/streams"

    assert_equal 201, post(streams, json: StreamConfiguration.poll.claims, headers: AUTH).status
    second = post(streams, json: StreamConfiguration.poll.claims, headers: AUTH)

    assert_equal 409, second.status
    assert_equal(
      { "error" => "stream_error", "error_description" => "Only one stream per receiver is allowed" }, json(second)
    )
    assert_equal 1, transmitter.streams.length
  end

  def test_poll_stream_gets_the_poll_endpoint_and_the_configured_issuer
    transmitter.set_stream_issuer("https://other.example")
    stream = transmitter.add_stream({ "stream_id" => "given", "delivery" => { "method" => POLL_URI } })

    assert_equal "given", stream["stream_id"]
    assert_equal "https://other.example", stream["iss"]
    assert_equal({ "method" => POLL_URI, "endpoint_url" => transmitter.poll_url }, stream["delivery"])
    assert_empty stream["events_delivered"]
    transmitter.set_stream_issuer("")
    transmitter.reset

    assert_equal transmitter.issuer, transmitter.add_stream({})["iss"]
    # Ruby only: nil restores the issuer as well, and a StreamConfiguration is a request
    transmitter.set_stream_issuer("https://other.example")
    transmitter.set_stream_issuer(nil)

    assert_equal transmitter.issuer, transmitter.add_stream(StreamConfiguration.poll)["iss"]
  end

  def test_status_verify_and_subject_endpoints
    stream_id = transmitter.add_stream(StreamConfiguration.poll.claims)["stream_id"]
    status_url = "#{transmitter.issuer}/ssf/status"
    status = post(status_url, json: { "stream_id" => stream_id }, headers: AUTH)

    assert_equal 200, status.status
    assert_equal({ "stream_id" => stream_id, "status" => "enabled" }, json(status))
    paused = post(status_url, json: { "stream_id" => stream_id, "status" => "paused" }, headers: AUTH)

    assert_equal "paused", json(paused)["status"]
    unknown = get(status_url, params: { "stream_id" => "x" }, headers: AUTH)

    assert_equal 404, unknown.status
    assert_equal({ "stream_id" => "x", "status" => "enabled" }, json(unknown))
    assert_equal 404, get(status_url, headers: AUTH).status

    verify = "#{transmitter.issuer}/ssf/verify"

    assert_equal 204, post(verify, json: { "stream_id" => stream_id, "state" => "s1" }, headers: AUTH).status
    assert_equal 204, post(verify, json: { "stream_id" => stream_id }, headers: AUTH).status
    assert_equal 204, post(verify, json: { "state" => { "n" => 1 } }, headers: AUTH).status
    # nil, where Python has "", for a request without state
    assert_equal ["s1", nil, '{"n":1}'], transmitter.verification_requests

    subject = Subjects.email("alice@example.com")
    subject_request = { "stream_id" => stream_id, "subject" => subject }
    add = post("#{transmitter.issuer}/ssf/subjects:add", json: subject_request, headers: AUTH)

    assert_equal 200, add.status
    remove = post("#{transmitter.issuer}/ssf/subjects:remove", json: subject_request, headers: AUTH)

    assert_equal 204, remove.status
    assert_equal 200, post("#{transmitter.issuer}/ssf/subjects:add", body: "", headers: AUTH).status
    assert_equal [subject, nil], transmitter.added_subjects
    assert_equal [subject], transmitter.removed_subjects
    assert_equal 204, post(verify, body: "not json", headers: AUTH).status
    assert_nil transmitter.verification_requests.last
    assert_equal 4, transmitter.verification_requests.length
  end

  # -- the poll endpoint -----------------------------------------------------------------------------

  def test_poll_returns_queued_sets_acks_and_errors_and_pages_by_max_events
    first = transmitter.set("CaepSessionRevoked", Subjects.email("alice@example.com"))
    second = transmitter.set("CaepCredentialChange", Subjects.email("bob@example.com"))
    third = transmitter.set("RiscAccountDisabled", Subjects.email("carol@example.com"))
    transmitter.queue_set(first)
    transmitter.queue_set(second)
    transmitter.queue_set_with_jti("custom", third)

    assert_equal 3, transmitter.queued_set_count
    jti = T.claims_of(first)["jti"]
    second_jti = T.claims_of(second)["jti"]

    page = post(transmitter.poll_url, json: { "maxEvents" => 2, "returnImmediately" => true }, headers: AUTH)

    assert_equal 200, page.status
    assert_equal({ "sets" => { jti => first, second_jti => second }, "moreAvailable" => true }, json(page))
    assert_equal 1, transmitter.poll_requests
    assert_equal({ "maxEvents" => 2, "returnImmediately" => true }, transmitter.last_poll_request)

    report = { "custom" => { "err" => "invalid_request", "description" => "bad" } }
    acked = post(transmitter.poll_url, json: { "ack" => [jti, "unknown"], "setErrs" => report }, headers: AUTH)

    assert_equal({ "sets" => { second_jti => second }, "moreAvailable" => false }, json(acked))
    assert_equal [jti], transmitter.acknowledged_sets
    assert_equal [T::ReportedError.new("custom", "invalid_request", "bad")], transmitter.reported_errors
    assert_equal 1, transmitter.queued_set_count

    # queueing again under the same jti replaces the SET
    replaced = transmitter.sign_set(T.claims_of(second))
    transmitter.queue_set(replaced)

    assert_equal 1, transmitter.queued_set_count
    empty = post(transmitter.poll_url, json: { "maxEvents" => 0 }, headers: AUTH)

    assert_equal({ "sets" => {}, "moreAvailable" => true }, json(empty))
    assert_equal 3, transmitter.poll_requests
    # ten by default, more than that stays available
    12.times { transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil)) }
    page = post(transmitter.poll_url, body: "", headers: AUTH)

    assert_equal 10, json(page)["sets"].length
    assert json(page)["moreAvailable"]
    assert_empty transmitter.last_poll_request
    # Ruby only: a SET without a jti is queued under a given one, a report without members is recorded
    assert_raises(ArgumentError) { transmitter.queue_set(T.unsigned({ "iss" => "i" })) }
    post(transmitter.poll_url, json: { "returnImmediately" => true, "setErrs" => { "x" => 1 } }, headers: AUTH)

    assert_equal T::ReportedError.new("x", nil, nil), transmitter.reported_errors.last
  end

  def test_poll_answers_at_once_without_a_hold_and_is_woken_by_a_queued_set
    started = monotonic

    assert_empty json(post(transmitter.poll_url, json: {}, headers: AUTH))["sets"]
    assert_operator monotonic - started, :<, 0.5

    transmitter.set_long_poll_hold(5)
    held = Thread.new { post(transmitter.poll_url, json: {}, headers: AUTH) }
    T.eventually(timeout: 1, what: "the held request") { transmitter.poll_requests == 2 }
    T.during(duration: 0.03, what: "the request is held") { held.alive? }
    encoded_set = transmitter.set("CaepSessionRevoked", Subjects.email("alice@example.com"))
    transmitter.queue_set(encoded_set)

    refute_nil held.join(1), "the held request was answered"
    assert_equal({ T.claims_of(encoded_set)["jti"] => encoded_set }, json(held.value)["sets"])
    assert_operator monotonic - started, :<, 2

    # a queued SET is answered at once, returnImmediately as well, and the hold elapses otherwise
    started = monotonic

    assert_equal 200, post(transmitter.poll_url, json: {}, headers: AUTH).status
    assert_operator monotonic - started, :<, 1
    transmitter.reset
    transmitter.set_long_poll_hold(0.05)
    started = monotonic
    immediate = post(transmitter.poll_url, json: { "returnImmediately" => true }, headers: AUTH)

    assert_equal({ "sets" => {}, "moreAvailable" => false }, json(immediate))
    assert_operator monotonic - started, :<, 0.04
    assert_empty json(post(transmitter.poll_url, json: {}, headers: AUTH))["sets"]
    assert_operator monotonic - started, :>=, 0.05
  end

  # The receiver gives up through the timeout of its request, where Python cancels the task.
  def test_long_poll_stops_when_the_receiver_gives_up
    transmitter.set_long_poll_hold(10)
    started = monotonic
    assert_raises(Faraday::TimeoutError) { post(transmitter.poll_url, json: {}, headers: AUTH, timeout: 0.05) }
    elapsed = monotonic - started

    assert_operator elapsed, :>=, 0.05
    assert_operator elapsed, :<, 1
    assert_equal 1, transmitter.poll_requests
    # the waiter is gone, a later queue_set wakes nothing stale and the next poll works
    transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil))

    assert_equal 1, json(post(transmitter.poll_url, json: {}, headers: AUTH, timeout: 0.05))["sets"].length
  end

  # Ruby only: a blocking request cannot be cancelled as a task can, so the caller says through the
  # context of the request that it gave up, or the test releases the held requests.
  def test_long_poll_stops_when_the_caller_cancels_or_the_polls_are_released
    transmitter.set_long_poll_hold(10)
    cancelled = false
    context = { cancelled: -> { cancelled } }
    held = Thread.new do
      post(transmitter.poll_url, json: {}, headers: AUTH, context: context)
    rescue Faraday::Error => e
      e
    end
    T.eventually(timeout: 1, what: "the held request") { transmitter.poll_requests == 1 }
    T.during(duration: 0.03, what: "the request is held") { held.alive? }
    cancelled = true

    refute_nil held.join(1), "the cancelled request ended"
    assert_instance_of Faraday::ConnectionFailed, held.value

    released = Thread.new { post(transmitter.poll_url, json: {}, headers: AUTH) }
    T.eventually(timeout: 1, what: "the second held request") { transmitter.poll_requests == 2 }
    transmitter.reset # does not end a held request, as in Python
    T.during(duration: 0.03, what: "the request is held") { released.alive? }
    transmitter.release_polls

    refute_nil released.join(1), "the released request was answered"
    assert_equal({ "sets" => {}, "moreAvailable" => false }, json(released.value))
  end

  # -- SETs and tokens -------------------------------------------------------------------------------

  def test_set_is_a_signed_set_verifiable_with_the_public_jwk
    subject = Subjects.complex_subject(
      user: Subjects.iss_sub(transmitter.issuer, "alice"), session: Subjects.opaque("session-1")
    )
    encoded = transmitter.set("CaepSessionRevoked", subject)
    public_key = JWT::JWK.new(json(get(transmitter.jwks_url))["keys"][0]).verify_key
    verified = JWT::EncodedToken.new(encoded)
    verified.verify_signature!(algorithm: "RS256", key: public_key)

    assert_equal({ "alg" => "RS256", "kid" => "test-key", "typ" => T::SECEVENT_JWT_TYPE }, verified.header)
    claims = verified.unverified_payload

    assert_equal transmitter.issuer, claims["iss"]
    assert_equal T::AUDIENCE, claims["aud"]
    assert_equal subject, claims["sub_id"]
    assert_equal 32, claims["jti"].length
    assert_in_delta Time.now.to_i, claims["iat"], 5
    payload = claims["events"][EventTypes::CAEP_SESSION_REVOKED]

    assert_in_delta Time.now.to_i, payload["event_timestamp"], 5
    assert_equal claims, T.claims_of(encoded)

    refute_includes transmitter.set_claims("CaepSessionRevoked", nil), "sub_id"
    refute_includes transmitter.set_claims("CaepSessionRevoked"), "sub_id"
    custom = transmitter.set_claims_with_payload(
      EventTypes::RISC_ACCOUNT_DISABLED, Subjects.email("a@b"), { "reason" => "hijacking" }
    )

    assert_equal({ EventTypes::RISC_ACCOUNT_DISABLED => { "reason" => "hijacking" } }, custom["events"])
    assert_equal(
      { EventTypes::CAEP_SESSION_REVOKED => {} },
      transmitter.set_claims_with_payload("CaepSessionRevoked", nil, nil)["events"]
    )
    assert_same T.shared_key, transmitter.key
    assert_equal "test-key", transmitter.signer.key_id
    built = transmitter.signer.sign(EasySsf.new_set(transmitter.issuer).event("CaepSessionRevoked").claims)
    token = JWT::EncodedToken.new(built)
    token.verify_signature!(algorithm: "RS256", key: public_key)

    assert_equal T::SECEVENT_JWT_TYPE, token.header["typ"]
  end

  def test_access_token_for_is_a_jwt_of_the_identity_provider
    issued_at = Time.utc(2026, 1, 1)
    token = transmitter.access_token_for("alice", "session-1", issued_at)

    assert_equal({ "alg" => "RS256", "kid" => "test-key", "typ" => T::JWT_TYPE }, JWT::EncodedToken.new(token).header)
    claims = T.claims_of(token)

    assert_equal transmitter.issuer, claims["iss"]
    assert_equal "alice", claims["sub"]
    assert_equal "session-1", claims["sid"]
    assert_equal issued_at.to_i, claims["iat"]
    assert_in_delta 300, claims["exp"] - Time.now.to_i, 5
  end

  # -- routing, the adapter, the Rack application, reset ---------------------------------------------

  def test_client_routes_to_the_transmitter_of_the_host_and_refuses_others
    other = TestTransmitter.new(location: MetadataLocation::SSF, host: "other.example")
    both = T.client_for(transmitter, other)

    assert_equal 200, both.get(transmitter.jwks_url).status
    assert_equal 200, both.get(other.jwks_url).status
    assert_equal 1, transmitter.requests
    assert_equal 1, other.requests
    refused = assert_raises(Faraday::ConnectionFailed) { both.get("https://unknown.example/realms/test/ssf/streams") }

    assert_match(%r{no route to https://unknown\.example}, refused.message)
    assert_includes refused.message, transmitter.issuer
    assert_includes refused.message, other.issuer
    assert_raises(Faraday::ConnectionFailed) { get(other.jwks_url) }
    assert_raises(Faraday::ConnectionFailed) { get("http://transmitter.example/realms/test/ssf/streams") }
    assert_raises(Faraday::ConnectionFailed) { get("https://transmitter.example:8443/realms/test/ssf/streams") }
    assert_equal 200, get("https://transmitter.example:443/realms/test/protocol/openid-connect/certs").status
    assert_same transmitter.client, transmitter.client
    # the adapter in a connection of one's own, where Python wraps transmitter.transport
    own = Faraday.new { |faraday| faraday.adapter T::InProcessAdapter, transmitter }

    assert_equal 200, own.get(transmitter.jwks_url).status
    assert_equal [transmitter], T::InProcessAdapter.new(nil, transmitter).transmitters
  end

  # Ruby only: the interceptor is what a wrapping transport or httpx.MockTransport is in Python.
  def test_interceptor_answers_before_the_transmitter_and_redirects_are_not_followed
    seen = []
    client = T.client_for(transmitter) do |request|
      seen << request
      case request.path
      when "/redirect" then T::Response.new(302, { "Location" => request.params["to"] })
      when "/status" then 429
      when "/triple" then [200, { "X-Custom" => "1" }, "body"]
      when "/json" then T::Response.json(200, { "method" => request.http_method, "body" => request.body })
      when "/down" then raise Faraday::ConnectionFailed, "connection refused"
      end
    end
    redirect = client.get("https://anywhere.example/redirect", { "to" => transmitter.jwks_url })

    assert_equal 302, redirect.status
    assert_equal transmitter.jwks_url, redirect.headers["location"]
    assert_equal "", redirect.body
    assert_equal 0, transmitter.requests, "the redirect was not followed"
    assert_equal 429, client.get("https://anywhere.example/status").status
    triple = client.get("https://anywhere.example/triple")

    assert_equal [200, "1", "body", "4"],
                 [triple.status, triple.headers["x-custom"], triple.body, triple.headers["content-length"]]
    echoed = client.post("https://anywhere.example/json", "sent", { "X-Sent" => "yes" })

    assert_equal({ "method" => "POST", "body" => "sent" }, json(echoed))
    assert_equal "yes", seen.last.headers["x-sent"]
    assert_equal "https://anywhere.example", seen.last.origin
    assert_raises(Faraday::ConnectionFailed) { client.get("https://anywhere.example/down") }
    # nil lets the request through to the transmitter of its host, or to nowhere
    assert_equal 200, client.get(transmitter.jwks_url).status
    assert_equal 1, transmitter.requests
    assert_raises(Faraday::ConnectionFailed) { client.get("https://anywhere.example/else") }
    mock = T.client_for { |request| T::Response.json(200, { "path" => request.path }) }

    assert_equal({ "path" => "/certs" }, json(mock.get("https://keys.example/certs")))
    assert_raises(ArgumentError) { T.client_for { "not a response" }.get("https://keys.example/") }
  end

  # Ruby only: a receiver bounds the size of a response through on_data.
  def test_streams_the_body_to_on_data_in_chunks
    body = "x" * ((64 << 10) + 10)
    transmitter.publish_document("/large.json", body)
    chunks = []
    on_data = proc { |chunk, received, env| chunks << [chunk.bytesize, received, env.status] }
    response = transmitter.client.get("https://transmitter.example/large.json") { |r| r.options.on_data = on_data }

    assert_equal [[64 << 10, 64 << 10, 200], [10, (64 << 10) + 10, 200]], chunks
    assert_equal "", response.body
    assert_equal body.bytesize.to_s, response.headers["Content-Length"]
    assert_equal body, get("https://transmitter.example/large.json").body

    # a body in chunks has no Content-Length; what on_data raises ends the request
    chunked = T.client_for { T::Response.new(200, {}, %w[ab cd ef]) }
    whole = chunked.get("https://stream.example/")

    assert_equal "abcdef", whole.body
    assert_nil whole.headers["Content-Length"]
    too_large = Class.new(StandardError)
    limit = proc { |_chunk, received, _env| raise too_large if received > 3 }
    assert_raises(too_large) { chunked.get("https://stream.example/") { |r| r.options.on_data = limit } }
    # an empty body is one empty chunk, as with the adapters of Faraday
    empty = []
    transmitter.client.post("#{transmitter.issuer}/ssf/verify", "{}", AUTH) do |r|
      r.options.on_data = proc { |chunk, received| empty << [chunk, received] }
    end

    assert_equal [["", 0]], empty
  end

  def test_records_the_user_agent_of_the_most_recent_request
    assert_nil transmitter.last_user_agent
    get(transmitter.jwks_url, headers: { "User-Agent" => "easyssf-test/1" })

    assert_equal "easyssf-test/1", transmitter.last_user_agent
  end

  # The client of the Ruby port is the blocking one; a held poll blocks the calling thread.
  def test_sync_client_serves_the_same_endpoints_including_a_held_poll
    assert_equal 200, get(transmitter.jwks_url).status
    token = post(transmitter.token_url, form: CLIENT_CREDENTIALS, basic: CREDENTIALS)

    assert_equal ACCESS_TOKEN, json(token)["access_token"]
    transmitter.set_long_poll_hold(0.03)
    started = monotonic

    assert_empty json(post(transmitter.poll_url, json: {}, headers: AUTH))["sets"]
    assert_operator monotonic - started, :>=, 0.03
    transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil))

    assert_equal 1, json(post(transmitter.poll_url, json: {}, headers: AUTH))["sets"].length
    assert_raises(Faraday::ConnectionFailed) { get("https://unknown.example/") }
  end

  # The Rack application is what the ASGI application is in Python
  # (test_asgi_application_serves_the_handler); Rack has no lifespan and no other scopes.
  def test_rack_application_serves_the_handler
    stream_id = transmitter.add_stream(StreamConfiguration.poll.claims)["stream_id"]
    env = {
      "REQUEST_METHOD" => "POST",
      "rack.url_scheme" => "https",
      "PATH_INFO" => "/realms/test/ssf/status",
      "QUERY_STRING" => "",
      "HTTP_HOST" => "transmitter.example",
      "HTTP_AUTHORIZATION" => "Bearer #{ACCESS_TOKEN}",
      "CONTENT_TYPE" => "application/json",
      "rack.input" => StringIO.new(JSON.generate({ "stream_id" => stream_id }))
    }
    status, headers, body = transmitter.rack.call(env)

    assert_equal 200, status
    assert_equal "application/json", headers["content-type"]
    assert_equal({ "stream_id" => stream_id, "status" => "enabled" }, JSON.parse(body.join))

    # a document by path with the query string and a server name instead of a host header
    status, _, body = transmitter.rack.call(
      {
        "REQUEST_METHOD" => "GET",
        "PATH_INFO" => "/realms/test/protocol/openid-connect/certs",
        "QUERY_STRING" => "a=1",
        "SERVER_NAME" => "127.0.0.1",
        "SERVER_PORT" => "8080"
      }
    )

    assert_equal 200, status
    assert_equal "test-key", JSON.parse(body.join)["keys"][0]["kid"]
    status, headers, body = transmitter.rack.call(env.merge("PATH_INFO" => "/realms/test/ssf/verify"))

    assert_equal [204, false, [""]], [status, headers.key?("content-type"), body]
  end

  def test_reset_forgets_streams_sets_and_reports_but_not_documents
    transmitter.add_stream(StreamConfiguration.poll.claims)
    transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil))
    transmitter.set_long_poll_hold(10)
    transmitter.set_available(false)
    transmitter.set_stream_issuer("https://other.example")
    transmitter.expire_access_tokens
    post("#{transmitter.issuer}/ssf/verify", json: { "state" => "s" }, headers: AUTH)
    requests = transmitter.requests
    transmitter.reset

    assert_empty transmitter.streams
    assert_equal 0, transmitter.queued_set_count
    assert_empty transmitter.verification_requests
    assert_equal 0, transmitter.poll_requests
    assert_equal requests, transmitter.requests
    assert_empty transmitter.last_poll_request
    assert_equal 200, post(transmitter.poll_url, json: {}, headers: AUTH).status
    assert_equal transmitter.issuer, transmitter.add_stream({})["iss"]
    assert_equal 200, get(transmitter.jwks_url).status
  end

  # -- 0.9.0: the push authorization header and keys of any type -------------------------------------

  def test_keeps_the_push_authorization_header_to_itself
    streams = "#{transmitter.issuer}/ssf/streams"
    delivery = { "method" => PUSH_URI, "endpoint_url" => "https://receiver.example/ssf/push" }
    created = json(
      post(streams, json: { "delivery" => delivery.merge("authorization_header" => "Bearer one") }, headers: AUTH)
    )
    stream_id = created["stream_id"]

    refute created["delivery"].key?("authorization_header")
    assert_equal "Bearer one", transmitter.push_authorization_header(stream_id)
    assert_nil transmitter.push_authorization_header("other")
    read = json(get(streams, params: { "stream_id" => stream_id }, headers: AUTH))

    refute read["delivery"].key?("authorization_header")
    # an update without the header leaves the one the transmitter has
    call(:patch, streams, json: { "stream_id" => stream_id, "description" => "renamed" }, headers: AUTH)

    assert_equal "Bearer one", transmitter.push_authorization_header(stream_id)
    patched = json(
      call(:patch, streams, headers: AUTH, json: {
             "stream_id" => stream_id, "delivery" => delivery.merge("authorization_header" => "Bearer two")
           })
    )

    refute patched["delivery"].key?("authorization_header")
    assert_equal "Bearer two", transmitter.push_authorization_header(stream_id)
    transmitter.reset

    assert_nil transmitter.push_authorization_header(stream_id)
  end

  # An OpenSSL::PKey has no key id: it is published without one, and with the one of a SigningKey.
  def test_publishes_keys_of_any_type_as_the_jwk_set
    ec_key = T::SigningKey.new("ec-key", OpenSSL::PKey::EC.generate("secp384r1"))
    jwk = { "kty" => "OKP", "crv" => "Ed25519", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid" => "okp" }
    transmitter.publish_jwks(ec_key, jwk, T.shared_key, OpenSSL::PKey::EC.generate("prime256v1"))
    keys = json(get(transmitter.jwks_url))["keys"]

    assert_equal(["ec-key", "okp", "test-key", nil], keys.map { |key| key["kid"] })
    assert_equal %w[EC P-384], keys[0].values_at("kty", "crv")
    assert_equal %w[EC P-256], keys[3].values_at("kty", "crv")
    assert(keys.none? { |key| key.key?("d") })
    transmitter.publish_jwks

    assert_equal({ "keys" => [] }, json(get(transmitter.jwks_url)))
  end

  # Ruby only: the test thread and the threads of a receiver use the transmitter at once.
  def test_is_safe_for_concurrent_use
    threads = Array.new(8) do |index|
      Thread.new do
        25.times do
          transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil))
          post(transmitter.poll_url, json: { "returnImmediately" => true, "maxEvents" => 1 }, headers: AUTH)
          get(transmitter.jwks_url, headers: { "User-Agent" => "thread-#{index}" })
        end
      end
    end
    threads.each(&:join)

    assert_equal 400, transmitter.requests
    assert_equal 200, transmitter.poll_requests
    assert_equal 200, transmitter.queued_set_count
  end

  private

  def monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def json(response)
    JSON.parse(response.body)
  end

  def get(url, **)
    call(:get, url, **)
  end

  def post(url, **)
    call(:post, url, **)
  end

  # A request with the transmitter's client: the body as JSON, as a form or as it is.
  def call(method, url, json: nil, form: nil, body: nil, headers: {}, params: nil, basic: nil, timeout: nil,
           context: nil)
    headers = headers.dup
    if json
      body = JSON.generate(json)
      headers["Content-Type"] = "application/json"
    elsif form
      body = URI.encode_www_form(form)
      headers["Content-Type"] = "application/x-www-form-urlencoded"
    end
    headers["Authorization"] = "Basic #{[basic.join(":")].pack("m0")}" if basic
    transmitter.client.run_request(method, url, body, headers) do |request|
      request.params.update(params) if params
      request.options.timeout = timeout if timeout
      request.options.context = context if context
    end
  end
end
