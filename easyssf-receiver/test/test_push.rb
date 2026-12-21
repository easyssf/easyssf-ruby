# frozen_string_literal: true

require "test_helper"
require "stringio"
require "rack"
require "rack/lint"
require "rack/mock_request"
require "easy_ssf/receiver"
require "easy_ssf/rack"
require "easy_ssf/testing"

# +SsfPushHandlerTests+ of the Java library, +receiver/push_test.go+ of the Go port,
# +tests/test_push.py+ of the Python port; the tests of its ASGI and WSGI applications are the
# tests of the Rack application here.
class PushTest < Minitest::Test
  include EasySsf

  TestTransmitter = EasySsf::Testing::TestTransmitter
  AUDIENCE = EasySsf::Testing::AUDIENCE
  JWKS_PATH = "/realms/test/protocol/openid-connect/certs"
  SECRET = "Bearer s3cr3t"

  # Counts the SETs it handled.
  class Recorder
    def initialize
      @lock = Mutex.new
      @count = 0
    end

    def handle(_context)
      @lock.synchronize { @count += 1 }
    end

    def count
      @lock.synchronize { @count }
    end
  end

  class RecordingMetrics < NoopMetrics
    def initialize
      super
      @lock = Mutex.new
      @sets = []
    end

    def set_received(transmitter, delivery, outcome)
      @lock.synchronize { @sets << [transmitter, delivery, outcome] }
    end

    def sets
      @lock.synchronize { @sets.dup }
    end
  end

  # A push handler that only records the size of the bodies it is given.
  class Spy
    attr_reader :seen

    def initialize
      @seen = []
    end

    def handle(_authorization, body)
      @seen << body.bytesize
      EasySsf::PushResponse.new(413, nil)
    end
  end

  # A +rack.input+ that hands out at most +chunk+ bytes per read and records what it was asked for.
  class ChunkedInput
    attr_reader :asked, :handed_out

    def initialize(size, chunk)
      @left = size
      @chunk = chunk
      @asked = []
      @handed_out = 0
    end

    def read(length = nil, _buffer = nil)
      @asked << length
      return nil if @left.zero?

      size = [length || @left, @chunk, @left].min
      @left -= size
      @handed_out += size
      "a" * size
    end
  end

  def verifier(transmitter)
    keys = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    JwtVerifier.new(transmitter.issuer, keys, EasySsf.default_verifier_options.with(expected_audiences: [AUDIENCE]))
  end

  def processor(transmitter, *handlers, options: nil)
    Processor.new(verifier(transmitter), dedup_store: InMemoryJtiDedupStore.new(10), options: options)
             .add_handler(*handlers)
  end

  def push_handler(transmitter, recorder)
    PushHandler.new(processor(transmitter, recorder, options: quiet), expected_authorization_header: SECRET)
  end

  # Options that keep the expected failures of handlers out of the output of the tests.
  def quiet(**)
    ProcessorOptions.new(logger: Logger.new(File::NULL), **)
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  def error_code(response)
    refute_nil response.body, "no error document"
    assert_equal response.body, JSON.parse(response.body_bytes)
    response.body["err"]
  end

  # what is refused

  def test_rejects_transmitter_that_does_not_authenticate
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    metrics = RecordingMetrics.new
    handler = PushHandler.new(processor(transmitter, recorder, options: quiet(metrics: metrics)),
                              expected_authorization_header: SECRET)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter)).b

    [nil, "", "Bearer wrong", "bearer s3cr3t", "Bearer s3cr3t ", "Bearer s3cr3", "#{SECRET}é"].each do |given|
      response = handler.handle(given, encoded_set)

      assert_equal 401, response.status, given.inspect
      refute_predicate response, :accepted?, given.inspect
      assert_equal "authentication_failed", error_code(response)
    end
    assert_equal 0, recorder.count, "nothing handled"
    # the transmitter is not known before the SET is read: nil, where Python counts ""
    assert_equal [[nil, DeliveryMethod::PUSH, SetOutcome::UNAUTHENTICATED]] * 7, metrics.sets
    # without an expected header anything goes
    [nil, "", "  "].each do |none|
      open_handler = PushHandler.new(processor(transmitter, recorder), expected_authorization_header: none)

      assert_equal 202, open_handler.handle("", encoded_set).status
      assert_equal 202, open_handler.handle(nil, encoded_set).status
    end
  end

  def test_rejects_invalid_set_with_error_document
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    handler = push_handler(transmitter, recorder)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"

    response = handler.handle(SECRET, transmitter.sign_set(claims).b)

    assert_equal 400, response.status
    assert_equal "invalid_audience", error_code(response)
    assert_includes response.body["description"], "not addressed"
    assert_equal "invalid_request", error_code(handler.handle(SECRET, "garbage".b))
    response = handler.handle(SECRET, "\xff\xfe".b)

    assert_equal 400, response.status
    assert_equal "invalid_request", error_code(response)
    assert_equal 0, recorder.count, "nothing handled"
  end

  def test_rejects_oversized_set
    transmitter = TestTransmitter.new

    response = push_handler(transmitter, Recorder.new).handle(SECRET, "a" * (MAX_SET_SIZE + 1))

    assert_equal 413, response.status
    assert_equal "invalid_request", error_code(response)
  end

  def test_asks_for_redelivery_when_handler_fails
    transmitter = TestTransmitter.new
    failing = ->(_context) { raise "nope" }
    handler = PushHandler.new(processor(transmitter, failing, options: quiet), expected_authorization_header: SECRET)

    response = handler.handle(SECRET, transmitter.set("CaepSessionRevoked", alice(transmitter)))

    assert_equal 500, response.status
    assert_nil response.body
    assert_nil response.body_bytes
  end

  def test_asks_for_redelivery_while_transmitter_keys_are_unavailable
    transmitter = TestTransmitter.new
    transmitter.remove_document(JWKS_PATH)
    handler = push_handler(transmitter, Recorder.new)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 503, handler.handle(SECRET, encoded_set).status, "503 while unavailable"
    transmitter.publish_jwks(transmitter.key)

    assert_equal 202, handler.handle(SECRET, encoded_set).status, "202 once available"
  end

  def test_asks_for_redelivery_while_another_instance_handles_the_set
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    started = Queue.new
    release = Queue.new
    slow = lambda do |_context|
      started << true
      release.pop
    end
    handler = PushHandler.new(processor(transmitter, slow, recorder), expected_authorization_header: SECRET)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    first = Thread.new { handler.handle(SECRET, encoded_set) }
    started.pop

    assert_equal 503, handler.handle(SECRET, encoded_set).status, "in progress"
    release << true

    assert_equal 202, first.value.status
    assert_equal 1, recorder.count
  end

  # what is accepted

  def test_accepts_and_handles_set
    transmitter = TestTransmitter.new
    recorder = Recorder.new

    response = push_handler(transmitter, recorder).handle(
      SECRET, transmitter.set("CaepSessionRevoked", alice(transmitter)).b
    )

    assert_equal 202, response.status
    assert_predicate response, :accepted?
    assert_nil response.body
    assert_equal 1, recorder.count
  end

  def test_accepts_duplicate_without_handling_it_again
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    handler = push_handler(transmitter, recorder)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter)).b
    handler.handle(SECRET, encoded_set)

    assert_equal 202, handler.handle(SECRET, encoded_set).status
    assert_equal 1, recorder.count, "duplicate accepted and skipped"
  end

  def test_authenticates_every_transmitter_with_its_own_header
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    metrics = RecordingMetrics.new
    handler = PushHandler.by_issuer(
      processor(transmitter, recorder, options: quiet(metrics: metrics)),
      ->(issuer) { issuer == transmitter.issuer ? "Bearer mine" : nil }
    )
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 401, handler.handle(SECRET, encoded_set).status
    assert_equal [transmitter.issuer, DeliveryMethod::PUSH, SetOutcome::UNAUTHENTICATED], metrics.sets.last
    assert_equal 401, handler.handle(nil, encoded_set).status
    assert_equal 202, handler.handle("Bearer mine", encoded_set).status
    # a SET of an unknown issuer needs no header to be rejected as invalid_issuer
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iss"] = "https://unknown.example"
    response = handler.handle("", transmitter.sign_set(claims))

    assert_equal 400, response.status
    assert_equal "invalid_issuer", error_code(response)
    assert_equal 1, handler.processor.handler_count
  end

  # Replaces +test_dropped_request_does_not_cancel_the_handlers+ of the Python port, where the
  # task of a request is cancelled when the transmitter disconnects and the processing is
  # shielded from that. Nothing cancels the thread of a request here; the nearest meaning: a
  # request nobody waits for any more is handled to the end and recorded.
  def test_dropped_request_does_not_cancel_the_handlers
    transmitter = TestTransmitter.new
    started = Queue.new
    release = Queue.new
    handled = Queue.new
    slow = lambda do |context|
      started << true
      release.pop
      handled << context.event_token.jti
    end
    handler = PushHandler.new(processor(transmitter, slow), expected_authorization_header: SECRET)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    request = Thread.new { handler.handle(SECRET, encoded_set) }
    started.pop
    # the transmitter gives up here: nobody reads the response of the request

    assert_empty handled, "the handler is still waiting"
    release << true
    Testing.eventually(what: "the handler finishes after the request was dropped") { handled.size == 1 }
    request.join

    assert_equal 202, handler.handle(SECRET, encoded_set).status, "the SET was recorded as processed"
    assert_equal 1, handled.size, "and not handled again"
  end

  def test_neither_the_expected_header_nor_the_set_is_logged_or_inspected
    transmitter = TestTransmitter.new
    log = StringIO.new
    options = ProcessorOptions.new(logger: Logger.new(log, level: Logger::DEBUG))
    handler = PushHandler.new(processor(transmitter, ->(_context) { raise "nope" }, options: options),
                              expected_authorization_header: SECRET)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    handler.handle("Bearer wrong", encoded_set)
    handler.handle(SECRET, encoded_set)
    handler.handle(SECRET, "garbage")

    refute_empty log.string
    refute_includes log.string, "s3cr3t"
    refute_includes log.string, "Bearer"
    refute_includes log.string, encoded_set
    refute_includes handler.inspect, "s3cr3t"
    assert_includes handler.inspect, "fixed header"
    assert_includes PushHandler.new(handler.processor).inspect, "open"
    assert_includes PushHandler.by_issuer(handler.processor) { |_issuer| SECRET }.inspect, "by issuer"
  end

  # the Rack application (the ASGI and WSGI applications of the Python port)

  def post(app, authorization, body)
    ::Rack::MockRequest.new(::Rack::Lint.new(app)).post(
      "/ssf/push", "HTTP_AUTHORIZATION" => authorization, "CONTENT_TYPE" => "application/secevent+jwt", input: body
    )
  end

  # +test_serves_push_endpoint_over_asgi+ and +test_serves_push_endpoint_over_wsgi+ of the Python
  # port; every request goes through <tt>Rack::Lint</tt>.
  def test_serves_push_endpoint_over_rack
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    app = EasySsf::Rack.push_app(push_handler(transmitter, recorder))

    response = post(app, SECRET, transmitter.set("CaepSessionRevoked", alice(transmitter)))

    assert_equal [202, ""], [response.status, response.body]
    assert_equal "0", response.headers["content-length"]
    assert_nil response.headers["content-type"]
    assert_equal 1, recorder.count
    response = post(app, SECRET, "garbage")

    assert_equal 400, response.status
    assert_equal PUSH_CONTENT_TYPE, response.headers["content-type"]
    assert_equal PUSH_CONTENT_LANGUAGE, response.headers["content-language"]
    assert_equal response.body.bytesize.to_s, response.headers["content-length"]
    assert_equal "invalid_request", JSON.parse(response.body)["err"]
    response = post(app, "Bearer wrong", "garbage")

    assert_equal 401, response.status
    assert_equal "authentication_failed", JSON.parse(response.body)["err"]
    response = ::Rack::MockRequest.new(::Rack::Lint.new(app)).get("/ssf/push")

    assert_equal [405, "POST", ""], [response.status, response.headers["allow"], response.body], "POST only"
    response = post(app, SECRET, "a" * (MAX_SET_SIZE + 1))

    assert_equal 413, response.status
    assert_equal "invalid_request", JSON.parse(response.body)["err"]
  end

  def test_rack_app_answers_a_plain_env_without_the_rack_gem
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    app = EasySsf::Rack::PushApp.new(push_handler(transmitter, recorder))
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    env = { "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => SECRET, "CONTENT_LENGTH" => encoded_set.bytesize.to_s,
            "rack.input" => StringIO.new("#{encoded_set}trailing bytes beyond the content length") }

    assert_equal [202, { "content-length" => "0" }, [""]], app.call(env)
    assert_equal 1, recorder.count
    # no input at all (Rack 3), a content length that is no number: an empty SET, rejected
    status, headers, body = app.call({ "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => SECRET,
                                       "CONTENT_LENGTH" => "many" })

    assert_equal 400, status
    assert_equal %w[content-language content-length content-type], headers.keys.sort
    assert_equal "invalid_request", JSON.parse(body.join)["err"]
    assert_equal [405, { "allow" => "POST", "content-length" => "0" }, [""]],
                 app.call({ "REQUEST_METHOD" => "PUT", "rack.input" => StringIO.new("x") })
    assert_raises(ArgumentError) { EasySsf::Rack::PushApp.new(Object.new) }
  end

  # +test_asgi_app_buffers_no_more_than_the_limit_whatever_the_chunks+ of the Python port: a
  # transmitter cannot make the endpoint buffer anything it likes, whatever the +CONTENT_LENGTH+
  # says and however the server hands the body over.
  def test_rack_app_buffers_no_more_than_the_limit_whatever_the_chunks
    [nil, "", "0", (10 * MAX_SET_SIZE).to_s, "nonsense", "-5"].each do |content_length|
      spy = Spy.new
      input = ChunkedInput.new(6 * MAX_SET_SIZE, 100_000)
      env = { "REQUEST_METHOD" => "POST", "HTTP_AUTHORIZATION" => SECRET, "rack.input" => input }
      env["CONTENT_LENGTH"] = content_length unless content_length.nil?

      status, = EasySsf::Rack.push_app(spy).call(env)

      assert_equal [MAX_SET_SIZE + 1], spy.seen, "one byte beyond the limit, not the body (#{content_length.inspect})"
      assert_equal 413, status
      assert_equal MAX_SET_SIZE + 1, input.handed_out, "the rest of the body was left unread"
      assert_operator input.asked.compact.max, :<=, MAX_SET_SIZE + 1
      refute_includes input.asked, nil, "never an unbounded read"
    end
    # a content length below the limit bounds the read
    spy = Spy.new
    input = ChunkedInput.new(1000, 300)
    EasySsf::Rack.push_app(spy).call({ "REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "700", "rack.input" => input })

    assert_equal [700], spy.seen
    assert_equal [700, 400, 100], input.asked
  end

  # +test_asgi_app_acknowledges_lifespan_events+ of the Python port has no counterpart: Rack has
  # no lifespan protocol and no connection types other than HTTP requests.

  # the header before the body, and an endpoint per transmitter

  # A +rack.input+ that fails the test when it is read.
  class Unread
    def read(*)
      raise Minitest::Assertion, "the body was read"
    end
  end

  # The status a Rack app answers a POST with; the body fails the test when it is read unless
  # one is given.
  def rack_post(app, path, authorization, body = nil, script_name: "")
    env = { "REQUEST_METHOD" => "POST", "SCRIPT_NAME" => script_name, "PATH_INFO" => path,
            "rack.input" => body.nil? ? Unread.new : StringIO.new(body) }
    env["HTTP_AUTHORIZATION"] = authorization unless authorization.nil?
    app.call(env).first
  end

  # +test_rejects_transmitter_that_does_not_authenticate_before_the_body_is_read+ of the Python
  # port, with the Rack application for its ASGI and WSGI applications.
  def test_rejects_transmitter_that_does_not_authenticate_before_the_body_is_read
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    handler = push_handler(transmitter, recorder)
    response = handler.authenticate("Bearer wrong")

    assert_equal 401, response&.status
    refute_nil handler.authenticate(nil)
    assert_nil handler.authenticate(SECRET), "the expected header"
    assert_equal 401, rack_post(EasySsf::Rack.push_app(handler), "/ssf/push", "Bearer wrong")
    assert_equal 0, recorder.count
  end

  def test_leaves_the_header_that_depends_on_the_issuer_to_the_handling_of_the_set
    transmitter = TestTransmitter.new
    handler = PushHandler.by_issuer(processor(transmitter, Recorder.new, options: quiet), ->(_issuer) { "Bearer mine" })
    # the expected header depends on the issuer of the SET, which is in the body
    assert_nil handler.authenticate("")
    assert_nil handler.authenticate("Bearer other")
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 401, handler.handle("Bearer other", encoded_set).status
    assert_equal 202, handler.handle("Bearer mine", encoded_set).status, "checked with the SET"
  end

  def test_unauthenticated_set_with_a_made_up_issuer_counts_for_no_transmitter
    transmitter = TestTransmitter.new
    metrics = RecordingMetrics.new
    handler = PushHandler.by_issuer(processor(transmitter, options: quiet(metrics: metrics)), ->(_) { "Bearer mine" })
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iss"] = "https://made-up.example"

    assert_equal 401, handler.handle("Bearer other", transmitter.sign_set(claims)).status
    # no transmitter is nil here, "" in the Python port
    assert_equal [nil, DeliveryMethod::PUSH, SetOutcome::UNAUTHENTICATED], metrics.sets.last
  end

  # A handler for two transmitters, each with a header of its own.
  def per_transmitter(recorder)
    first = TestTransmitter.new(host: "first.example")
    second = TestTransmitter.new(host: "second.example")
    routing = IssuerRoutingVerifier.new({ first.issuer => verifier(first), second.issuer => verifier(second) })
    headers = { first.issuer => "Bearer first", second.issuer => "Bearer second" }
    p = Processor.new(routing, options: quiet).add_handler(recorder)
    [first, second, PushHandler.by_issuer(p, ->(issuer) { headers[issuer] })]
  end

  def test_endpoint_of_a_transmitter_rejects_the_set_of_another_transmitter
    recorder = Recorder.new
    first, second, handler = per_transmitter(recorder)
    # a valid SET of the second transmitter, at the endpoint and with the header of the first
    encoded_set = second.set("CaepSessionRevoked", alice(second))
    response = handler.handle_for(first.issuer, "Bearer first", encoded_set)

    assert_equal 400, response.status
    assert_equal "invalid_issuer", error_code(response)
    assert_equal 0, recorder.count
    # nor with the header of the second
    assert_equal 401, handler.handle_for(first.issuer, "Bearer second", encoded_set).status
  end

  def test_endpoint_of_a_transmitter_rejects_what_is_no_set
    first, _, handler = per_transmitter(Recorder.new)
    response = handler.handle_for(first.issuer, "Bearer first", "garbage".b)

    assert_equal 400, response.status
    assert_equal "invalid_request", error_code(response)
    assert_equal 413, handler.handle_for(first.issuer, "Bearer first", "a" * (MAX_SET_SIZE + 1)).status
    assert_equal 400, handler.handle_for(first.issuer, "Bearer first", "\xff\xfe".b).status
  end

  def test_endpoint_of_a_transmitter_accepts_and_handles_its_set
    recorder = Recorder.new
    first, _, handler = per_transmitter(recorder)
    encoded_set = first.set("CaepSessionRevoked", alice(first))
    response = handler.handle_for(first.issuer, "Bearer first", encoded_set)

    assert_predicate response, :accepted?
    assert_equal 1, recorder.count
  end

  def test_endpoint_of_a_transmitter_checks_its_header_before_the_body_is_read
    recorder = Recorder.new
    first, second, handler = per_transmitter(recorder)

    assert_equal 401, handler.authenticate_for(first.issuer, "Bearer second")&.status
    assert_nil handler.authenticate_for(first.issuer, "Bearer first")
    assert_nil handler.authenticate_for(second.issuer, "Bearer second"), "its own header"
    endpoint = handler.for_transmitter(first.issuer)

    assert_kind_of EasySsf::PushEndpoint, endpoint
    assert_includes endpoint.inspect, first.issuer
    assert_equal 401, rack_post(EasySsf::Rack.push_app(endpoint), "/ssf/push/first", "Bearer second")
    body = first.set("CaepSessionRevoked", alice(first))

    assert_equal 202, rack_post(EasySsf::Rack.push_app(endpoint), "/ssf/push/first", "Bearer first", body)
    assert_equal 1, recorder.count
  end

  # +test_serves_several_endpoints_by_path_over_asgi+ and +..._over_wsgi+ of the Python port;
  # every request of the client goes through <tt>Rack::Lint</tt>.
  def test_serves_several_endpoints_by_path_over_rack
    recorder = Recorder.new
    first, second, handler = per_transmitter(recorder)
    endpoints = { "/ssf/push" => handler, "/ssf/push/second" => handler.for_transmitter(second.issuer) }
    app = EasySsf::Rack.push_endpoints_app(endpoints)

    assert_equal ["/ssf/push", "/ssf/push/second"], app.paths
    client = ::Rack::MockRequest.new(::Rack::Lint.new(app))
    of_first = first.set("CaepSessionRevoked", alice(first))
    of_second = second.set("CaepSessionRevoked", alice(second))
    second_header = { "HTTP_AUTHORIZATION" => "Bearer second" }

    assert_equal 202, client.post("/ssf/push", input: of_first, "HTTP_AUTHORIZATION" => "Bearer first").status
    assert_equal 202, client.post("/ssf/push/second", input: of_second, **second_header).status
    assert_equal 404, client.post("/ssf/push/first", input: of_first, **second_header).status
    assert_equal 404, client.post("/ssf/push/", input: of_first, **second_header).status
    assert_equal 405, client.get("/ssf/push/second").status
    assert_equal 2, recorder.count
    # mounted at the endpoint path: the mount point is in SCRIPT_NAME
    assert_equal 404, rack_post(app, "/second", "Bearer first")
    assert_equal 401, rack_post(app, "/second", nil, script_name: "/ssf/push"),
                 "found below the mount point, and the header checked first"
    assert_equal 404, rack_post(app, "/second", "Bearer second", script_name: "/other")
  end
end
