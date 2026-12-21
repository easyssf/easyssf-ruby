# frozen_string_literal: true

require "test_helper"
require "json"
require "logger"
require "stringio"
require "rack"
require "rack/builder"
require "rack/lint"
require "rack/mock_request"
require "easy_ssf/receiver"
require "easy_ssf/rack"
require "easy_ssf/testing"

# The configured receiver on Rack: its push endpoint end to end against the test transmitter, the
# revocation guard and middleware, the lifecycle and the health application. The port of
# +tests/test_fastapi.py+ of +easyssf-receiver-fastapi+ of the Python port, the counterpart of
# the tests of the Rust +easyssf-receiver-axum+ crate: a router is a Rack application mounted
# with <tt>Rack::Builder#map</tt>, +revocation_dependency+ is EasySsf::Rack.revocation_guard,
# +receiver_lifespan+ is EasySsf::Rack.start. Every request goes through <tt>Rack::Lint</tt>
# unless the test says why not. The tests of PushApp and RevocationMiddleware by themselves are
# in +test_push.rb+ and +test_revocation.rb+.
#
# Left out as FastAPI-only: +test_revocation_dependency_accepts_an_async_extractor+ (there is no
# async callable here; the block form of the extractor is tested in its place) and
# +test_lifespan_wraps_the_lifespan_of_the_application+ (Rack has no lifespan to wrap).
class RackTest < Minitest::Test
  include EasySsf
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  AUDIENCE = EasySsf::Testing::AUDIENCE
  SECRET = "Bearer s3cr3t"
  PUSH_HEADERS = { "HTTP_AUTHORIZATION" => SECRET, "CONTENT_TYPE" => "application/secevent+jwt" }.freeze
  IDP = "https://idp.example"
  ME = ->(_env) { [200, { "content-type" => "application/json" }, ['{"user":"alice"}']] }

  # Counts the SETs it handled.
  class Recorder
    attr_reader :count

    def initialize
      @count = 0
    end

    def handle(_context)
      @count += 1
    end
  end

  # A revocation store that fails every call.
  class FailingStore
    include EasySsf::TokenRevocationStore

    def revoke_session(_issuer, _session_id)
      raise EasySsf::StoreError, RuntimeError.new("down")
    end

    def revoke_subject(_issuer, _subject, _revoked_at)
      raise EasySsf::StoreError, RuntimeError.new("down")
    end

    def session_revoked?(_issuer, _session_id)
      raise EasySsf::StoreError, RuntimeError.new("down")
    end

    def subject_revoked_at(_issuer, _subject)
      raise EasySsf::StoreError, RuntimeError.new("down")
    end
  end

  # A +rack.input+ that hands its content out in chunks, for a request without a content length.
  class ChunkedInput
    def initialize(size, chunk)
      @left = size
      @chunk = chunk
    end

    def read(length = nil, _buffer = nil)
      return nil if @left.zero?

      size = [length || @left, @chunk, @left].min
      @left -= size
      "a" * size
    end
  end

  def quiet
    Logger.new(File::NULL)
  end

  def push_config(transmitter)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = SECRET
    config
  end

  def receiver(config, transmitter, **)
    Receiver.new(config, http_client: transmitter.client, logger: quiet, **)
  end

  # The application mounted at the path, as a +config.ru+ does it, behind <tt>Rack::Lint</tt>.
  def mounted(path, app)
    ::Rack::Lint.new(::Rack::Builder.app { map(path) { run app } })
  end

  def client_of(app)
    ::Rack::MockRequest.new(app)
  end

  def claims_of_env(env)
    token = env["HTTP_X_TOKEN"]
    return nil if token.nil?

    issuer, subject, session_id = token.split("|")
    TokenClaims.new(issuer: issuer, subject: subject, session_id: session_id, issued_at: Time.now.utc)
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  # -- the push application ---------------------------------------------------------------------------

  def test_push_route_rejects_a_request_without_the_authorization_header
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    app = mounted("/ssf/push", EasySsf::Rack.push_app(receiver.push_handler))
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    response = client_of(app).post("/ssf/push", "CONTENT_TYPE" => "application/secevent+jwt", input: encoded_set)

    assert_equal 401, response.status
    assert_equal "application/json", response.headers["content-type"]
    assert_equal "en", response.headers["content-language"]
    assert_equal "authentication_failed", JSON.parse(response.body)["err"]
  end

  def test_push_route_accepts_a_set_and_invokes_the_handlers
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    receiver = receiver(push_config(transmitter), transmitter,
                        handlers: [EasySsf.for_event("CaepSessionRevoked", recorder)])
    app = mounted("/ssf/push", EasySsf::Rack.push_app(receiver.push_handler))
    subject = Subjects.complex_subject(user: alice(transmitter), session: Subjects.opaque("s1"))
    response = client_of(app).post("/ssf/push", input: transmitter.set("CaepSessionRevoked", subject), **PUSH_HEADERS)

    assert_equal 202, response.status
    assert_equal "", response.body
    refute response.headers.key?("content-type")
    refute response.headers.key?("content-language")
    assert_equal 1, recorder.count
    assert receiver.token_revocation_store.session_revoked?(transmitter.issuer, "s1")
  end

  def test_push_route_rejects_an_invalid_set_with_an_error_document
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    client = client_of(mounted("/ssf/push", EasySsf::Rack.push_app(receiver.push_handler)))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    unknown_key = EasySsf::Testing.sign(EasySsf::Testing.shared_key.with_key_id("unknown"),
                                        EasySsf::Testing::SECEVENT_JWT_TYPE, claims)
    garbage = client.post("/ssf/push", input: "not-a-security-event-token", **PUSH_HEADERS)
    response = client.post("/ssf/push", input: unknown_key, **PUSH_HEADERS)

    # not a JWS at all: no issuer to route it by
    assert_equal 400, garbage.status
    assert_equal "invalid_issuer", JSON.parse(garbage.body)["err"]
    assert_equal 400, response.status
    assert_equal "application/json", response.headers["content-type"]
    assert_equal "en", response.headers["content-language"]
    assert_equal({ "err" => "invalid_key", "description" => "The SET is signed with an unknown key" },
                 JSON.parse(response.body))
  end

  def test_push_route_rejects_an_oversized_body_by_its_content_length
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    app = mounted("/ssf/push", EasySsf::Rack.push_app(receiver.push_handler))
    response = client_of(app).post("/ssf/push", input: "a" * (MAX_SET_SIZE + 1), **PUSH_HEADERS)

    assert_equal 413, response.status
    assert_equal({ "err" => "invalid_request", "description" => "The SET is too large" }, JSON.parse(response.body))
    assert_equal "en", response.headers["content-language"]
  end

  # without <tt>Rack::Lint</tt>, whose input wrapper wants more of an input than a +read+
  def test_push_route_rejects_an_oversized_body_sent_in_chunks
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    app = EasySsf::Rack.push_app(receiver.push_handler)
    env = { "REQUEST_METHOD" => "POST", "rack.input" => ChunkedInput.new(((MAX_SET_SIZE / 1024) + 1) * 1024, 1024) }
    status, _headers, body = app.call(env.merge(PUSH_HEADERS))

    assert_equal 413, status
    assert_equal "invalid_request", JSON.parse(body.join)["err"]
  end

  def test_push_route_buffers_no_more_than_the_limit_whatever_the_chunks
    seen = []
    spy = Object.new
    spy.define_singleton_method(:handle) do |_authorization, body|
      seen << body.bytesize
      EasySsf::PushResponse.new(413, nil)
    end
    env = { "REQUEST_METHOD" => "POST", "rack.input" => ChunkedInput.new(4 * MAX_SET_SIZE, 4 * MAX_SET_SIZE) }
    status, = EasySsf::Rack.push_app(spy).call(env.merge(PUSH_HEADERS))

    assert_equal 413, status
    assert_equal [MAX_SET_SIZE + 1], seen, "one byte beyond the limit, not the chunk"
  end

  def test_push_route_answers_other_methods_with_405 # rubocop:disable Naming/VariableNumber -- the name of the other ports
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    app = mounted("/ssf/push", EasySsf::Rack.push_app(receiver.push_handler))

    assert_equal 405, client_of(app).get("/ssf/push").status
  end

  def test_push_router_for_mounts_at_the_configured_path
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.push.endpoint_path = "/events/ssf"
    receiver = receiver(config, transmitter)
    push_app = EasySsf::Rack.push_app_for(receiver)

    assert_instance_of EasySsf::Rack::PushApp, push_app
    assert_same receiver.push_handler, push_app.push_handler
    client = client_of(mounted(receiver.push_endpoint_path, push_app))
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 202, client.post("/events/ssf", input: encoded_set, **PUSH_HEADERS).status
    assert_equal 404, client.post("/ssf/push", input: encoded_set, **PUSH_HEADERS).status
  end

  # not in the Python suite, whose transmitters share the one route as well: the one application
  # serves every configured transmitter, each with the header it expects
  def test_push_app_for_serves_every_transmitter_of_the_receiver
    first = TestTransmitter.new(host: "first.example")
    second = TestTransmitter.new(host: "second.example")
    config = push_config(first)
    other = EasySsf.default_transmitter_config
    other.transmitter_issuer = second.issuer
    other.expected_audience = AUDIENCE
    config.transmitters = { "second" => other }
    recorder = Recorder.new
    receiver = Receiver.new(config, http_client: EasySsf::Testing.client_for(first, second), handlers: [recorder],
                                    logger: quiet)
    client = client_of(mounted(receiver.push_endpoint_path, EasySsf::Rack.push_app_for(receiver)))
    of_first = first.set("CaepSessionRevoked", alice(first))
    of_second = second.set("CaepSessionRevoked", alice(second))

    assert_equal 401, client.post("/ssf/push", input: of_first).status
    assert_equal 202, client.post("/ssf/push", input: of_first, **PUSH_HEADERS).status
    assert_equal 202, client.post("/ssf/push", input: of_second).status, "the second expects no header"
    assert_equal 2, recorder.count
  end

  # an endpoint per transmitter

  # A +rack.input+ that fails the test when it is read. Not behind <tt>Rack::Lint</tt>, which
  # wraps the input.
  class Unread
    def read(*)
      raise Minitest::Assertion, "the body was read"
    end
  end

  def test_push_route_rejects_a_request_without_the_header_before_its_body_is_read
    transmitter = TestTransmitter.new
    app = EasySsf::Rack.push_app_for(receiver(push_config(transmitter), transmitter))
    status, _, body = app.call(
      { "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => "Bearer wrong", "rack.input" => Unread.new }
    )

    assert_equal 401, status
    assert_equal "authentication_failed", JSON.parse(body.join)["err"]
  end

  def test_push_router_for_mounts_the_endpoints_the_configuration_asks_for
    first = TestTransmitter.new(host: "first.example")
    second = TestTransmitter.new(host: "second.example")
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = first.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = "Bearer first"
    config.push.endpoints = "both"
    other = TransmitterConfig.new(transmitter_issuer: second.issuer, expected_audience: AUDIENCE)
    other.push.expected_auth_header = "Bearer second"
    config.transmitters = { "second" => other }
    http_client = EasySsf::Testing.client_for(first, second)
    receiver = Receiver.new(config, http_client: http_client, logger: quiet)
    push_app = EasySsf::Rack.push_app_for(receiver)

    assert_instance_of EasySsf::Rack::PushEndpointsApp, push_app
    client = client_of(mounted(receiver.push_endpoint_path, push_app))
    of_first = first.set("CaepSessionRevoked", alice(first))
    of_second = second.set("CaepSessionRevoked", alice(second))
    post = ->(path, authorization, body) { client.post(path, input: body, "HTTP_AUTHORIZATION" => authorization) }

    assert_equal 202, post.call("/ssf/push", "Bearer second", of_second).status
    assert_equal 202, post.call("/ssf/push/default", "Bearer first", of_first).status
    assert_equal 401, post.call("/ssf/push/second", "Bearer first", of_second).status
    wrong = post.call("/ssf/push/second", "Bearer second", of_first)

    assert_equal 400, wrong.status
    assert_equal "invalid_issuer", JSON.parse(wrong.body)["err"]
    assert_equal 404, post.call("/ssf/push/unknown", "Bearer second", of_second).status
    config.push.endpoints = "per-transmitter"
    per_transmitter = Receiver.new(config, http_client: http_client, logger: quiet)
    client = client_of(mounted(per_transmitter.push_endpoint_path, EasySsf::Rack.push_app_for(per_transmitter)))

    assert_equal 404, post.call("/ssf/push", "Bearer first", of_first).status, "no shared endpoint"
    assert_equal 202, post.call("/ssf/push/default", "Bearer first", of_first).status
    # served at the root as well, as the paths are those of the whole application
    at_root = client_of(::Rack::Lint.new(EasySsf::Rack.push_app_for(per_transmitter)))

    assert_equal 202, at_root.post("/ssf/push/second", input: of_second, "HTTP_AUTHORIZATION" => "Bearer second").status
  end

  # +into_response+ of the FastAPI integration is what PushApp does with the response of the
  # push handler
  def test_into_response_sets_the_headers_only_with_a_body
    responses = [PushResponse.new(202), PushResponse.error(400, "invalid_key", "The signature of the SET is invalid")]
    handler = Object.new
    handler.define_singleton_method(:handle) { |_authorization, _body| responses.shift }
    client = client_of(::Rack::Lint.new(EasySsf::Rack.push_app(handler)))
    accepted = client.post("/", input: "set")

    assert_equal [202, ""], [accepted.status, accepted.body]
    refute accepted.headers.key?("content-type")
    rejected = client.post("/", input: "set")

    assert_equal 400, rejected.status
    assert_equal "application/json", rejected.headers["content-type"]
    assert_equal "en", rejected.headers["content-language"]
    assert_equal '{"err":"invalid_key","description":"The signature of the SET is invalid"}', rejected.body
  end

  # -- the revocation guard and middleware --------------------------------------------------------------

  # An application whose one route asks the guard first, as a +before+ filter does.
  def guarded_app(store, extract = method(:claims_of_env))
    reject_revoked = EasySsf::Rack.revocation_guard(store, extract, logger: quiet)
    ::Rack::Lint.new(->(env) { reject_revoked.call(env) || ME.call(env) })
  end

  def test_revocation_dependency_lets_a_request_without_or_with_a_valid_token_through
    client = client_of(guarded_app(InMemoryTokenRevocationStore.new))

    assert_equal 200, client.get("/api/me").status, "no token"
    response = client.get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s1")

    assert_equal 200, response.status
    assert_equal({ "user" => "alice" }, JSON.parse(response.body))
  end

  def test_revocation_dependency_rejects_a_revoked_token_with_401_and_the_challenge
    store = InMemoryTokenRevocationStore.new
    store.revoke_session(IDP, "s1")
    client = client_of(guarded_app(store))
    response = client.get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s1")
    other = client.get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s2")

    assert_equal 401, response.status
    assert_equal REVOKED_WWW_AUTHENTICATE, response.headers["www-authenticate"]
    assert_equal 200, other.status, "another session of the same user"
  end

  # in the place of +test_revocation_dependency_accepts_an_async_extractor+: the extractor as a
  # block, and the receiver in the place of its store
  def test_revocation_guard_takes_the_receiver_and_the_extractor_as_a_block
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    receiver.token_revocation_store.revoke_subject(IDP, "alice", Time.now.utc + 60)
    reject_revoked = EasySsf::Rack.revocation_guard(receiver) { |env| claims_of_env(env) }
    status, headers, = reject_revoked.call({ "HTTP_X_TOKEN" => "#{IDP}|alice|s1" })

    assert_equal 401, status
    assert_equal REVOKED_WWW_AUTHENTICATE, headers["www-authenticate"]
    assert_nil reject_revoked.call({ "HTTP_X_TOKEN" => "#{IDP}|bob|s1" })
    assert_nil reject_revoked.call({})
    assert_raises(ArgumentError) { EasySsf::Rack.revocation_guard(receiver) }
    assert_raises(ArgumentError) { EasySsf::Rack.revocation_guard(receiver, ME) { |_env| nil } }
  end

  def test_revocation_dependency_answers_503_when_the_store_fails
    client = client_of(guarded_app(FailingStore.new))
    response = client.get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s1")
    anonymous = client.get("/api/me")

    assert_equal 503, response.status
    assert_equal 200, anonymous.status, "no token, no lookup"
  end

  def test_revocation_middleware_guards_the_application
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    store = receiver.token_revocation_store
    store.revoke_session(IDP, "s1")
    extract = method(:claims_of_env)
    app = ::Rack::Builder.app do
      use ::Rack::Lint
      use EasySsf::Rack::RevocationMiddleware, store: store, extract: extract
      run ME
    end
    allowed = client_of(app).get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s2")
    revoked = client_of(app).get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s1")

    assert_equal 200, allowed.status
    assert_equal 401, revoked.status
    assert_equal REVOKED_WWW_AUTHENTICATE, revoked.headers["www-authenticate"]
  end

  def test_revocation_middleware_answers_503_when_the_store_fails
    extract = method(:claims_of_env)
    logger = quiet
    app = ::Rack::Builder.app do
      use ::Rack::Lint
      use EasySsf::Rack::RevocationMiddleware, store: FailingStore.new, extract: extract, logger: logger
      run ME
    end

    assert_equal 503, client_of(app).get("/api/me", "HTTP_X_TOKEN" => "#{IDP}|alice|s1").status
  end

  # -- the lifecycle ------------------------------------------------------------------------------------

  # Registers the hooks instead of <tt>Kernel#at_exit</tt>, so that the test can run them.
  def exit_hooks
    hooks = []
    [hooks, ->(&hook) { hooks << hook }]
  end

  # +receiver_lifespan+ is EasySsf::Rack.start: the receiver starts with the call and is closed
  # by the hook the call registers for the exit of the process.
  def test_lifespan_starts_and_stops_the_receiver
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    hooks, on_exit = exit_hooks

    refute_predicate receiver, :started?
    assert_same receiver, EasySsf::Rack.start(receiver, on_exit: on_exit)
    assert_predicate receiver, :started?
    assert_equal 1, hooks.size
    hooks[0].call

    refute_predicate receiver, :started?
    assert_predicate receiver, :closed?
    hooks[0].call # the hook of a receiver that was stopped already does nothing
  end

  # not in the Python suite: an exit hook is inherited by a forked process, the threads of the
  # receiver are not
  def test_exit_hook_leaves_the_receiver_alone_in_a_forked_process
    skip "needs fork" unless Process.respond_to?(:fork)

    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    hooks, on_exit = exit_hooks
    EasySsf::Rack.start(receiver, on_exit: on_exit)
    in_child = IO.pipe.then do |reader, writer|
      child = fork do
        reader.close
        hooks[0].call
        writer.write(receiver.closed? ? "closed" : "left alone")
        writer.close
        exit!(0) # not the exit hooks of the test run
      end
      writer.close
      Process.wait(child)
      reader.read
    ensure
      reader.close
    end

    assert_equal "left alone", in_child
    hooks[0].call

    assert_predicate receiver, :closed?
  end

  def test_exit_hook_logs_what_closing_the_receiver_raises
    transmitter = TestTransmitter.new
    log = StringIO.new
    receiver = Receiver.new(push_config(transmitter), http_client: transmitter.client, logger: Logger.new(log))
    hooks, on_exit = exit_hooks
    EasySsf::Rack.start(receiver, on_exit: on_exit)
    receiver.define_singleton_method(:close) { raise IOError, "flush failed" }
    hooks[0].call

    assert_includes log.string, "Could not stop the SSF receiver: IOError: flush failed"
  end

  # -- the health application ---------------------------------------------------------------------------

  def test_health_route_answers_200_while_healthy_or_degraded
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    client = client_of(mounted("/health", EasySsf::Rack.health_app(receiver)))
    degraded = client.get("/health")

    assert_equal 200, degraded.status
    assert_equal "application/json", degraded.headers["content-type"]
    assert_equal "degraded", JSON.parse(degraded.body)["status"]
    assert_equal "default", JSON.parse(degraded.body)["transmitters"][0]["name"]
    # a verified SET means the metadata and the keys were fetched: healthy
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 202, receiver.push_handler.handle(SECRET, encoded_set).status
    healthy = client.get("/health")

    assert_equal 200, healthy.status
    assert_equal "healthy", JSON.parse(healthy.body)["status"]
    assert_equal "In contact with the SSF transmitter(s)", JSON.parse(healthy.body)["description"]
  end

  def test_health_route_answers_503_when_unhealthy
    transmitter = TestTransmitter.new
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.expected_audience = AUDIENCE
    config.delivery_method = "poll"
    config.poll.endpoint_url = transmitter.poll_url
    config.poll.interval = 0.05
    config.transmitter_access_token = "token"
    receiver = receiver(config, transmitter)
    transmitter.set_available(false)
    hooks, on_exit = exit_hooks
    EasySsf::Rack.start(receiver, on_exit: on_exit)
    begin
      poller = receiver.transmitters[0].poller
      eventually(what: "a failed poll") { !poller.last_poll_error.nil? }
      response = client_of(mounted("/ready", EasySsf::Rack.health_app(receiver))).get("/ready")
    ensure
      hooks[0].call
    end

    assert_equal 503, response.status
    assert_equal "unhealthy", JSON.parse(response.body)["status"]
    refute_nil JSON.parse(response.body)["transmitters"][0]["pollError"]
  end

  def test_health_route_is_mounted_at_the_given_path
    ["/health", "/ready"].each do |path|
      transmitter = TestTransmitter.new
      receiver = receiver(push_config(transmitter), transmitter)
      client = client_of(mounted(path, EasySsf::Rack.health_app(receiver)))

      assert_equal 200, client.get(path).status
      assert_equal 404, client.get("/elsewhere").status
    end
  end

  # not in the Python suite, where the router decides: GET and HEAD only, and a HEAD without a body
  def test_health_app_answers_get_and_head_only
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), transmitter)
    app = EasySsf::Rack.health_app(receiver)
    client = client_of(::Rack::Lint.new(app))
    head = client.head("/")

    assert_equal [200, ""], [head.status, head.body]
    assert_equal client.get("/").body.bytesize.to_s, head.headers["content-length"]
    post = client.post("/", input: "x")

    assert_equal [405, "GET, HEAD"], [post.status, post.headers["allow"]]
    assert_same receiver, app.receiver
    assert_raises(ArgumentError) { EasySsf::Rack.health_app(Object.new) }
  end
end
