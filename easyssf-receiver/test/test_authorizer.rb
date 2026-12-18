# frozen_string_literal: true

require "test_helper"
require "logger"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# +receiver/authorizer_test.go+ of the Go port, +tests/test_authorizer.py+ of the Python port: the
# authorizers and the retries of the calls to the transmitter.
#
# The Python tests drive the authorizers and the retries through +StreamClient+, +MetadataResolver+
# and the +TestTransmitter+. Here most go through <tt>EasySsf.exchange</tt>, which the stream
# client calls the transmitter with (mark the request, authorize it, send it, retry, once more
# after a 401), against a FlakyTransport behind Faraday's test adapter. Where a Python test
# expects the +StreamError+ of the stream client, the test calls a StreamClient whose management
# calls go to the FlakyTransport (its metadata comes from a +TestTransmitter+).
class AuthorizerTest < Minitest::Test
  ISSUER = "https://transmitter.example"
  ACCESS_TOKEN = "test-access-token"

  Request = Struct.new(:http_method, :url, :headers, :endpoint)
  Response = Struct.new(:status, :headers, :body)

  # Fails the first +failures+ requests with the status, or a connection error if the status is 0,
  # and records every request that reaches it; plays the transmitter for the others: 401 without
  # the bearer token it expects, if it expects one, 200 otherwise.
  class FlakyTransport
    attr_accessor :status, :failures, :attempts, :expected_token
    attr_reader :headers, :requests, :client

    def initialize(status, failures)
      @status = status
      @failures = failures
      @headers = {}
      @attempts = 0
      @requests = []
      stubs = Faraday::Adapter::Test::Stubs.new
      %i[get post].each { |method| stubs.public_send(method, /.*/) { |env| handle(env) } }
      @client = Faraday.new { |connection| connection.adapter :test, stubs }
    end

    def handle(env)
      @attempts += 1
      @requests << Request.new(env.method, env.url, env.request_headers.dup, EasySsf.endpoint_of(env))
      if @attempts <= @failures
        raise Faraday::ConnectionFailed, "connection refused" if @status.zero?

        return [@status, @headers.dup, ""]
      end
      return [401, {}, ""] if @expected_token && env.request_headers["Authorization"] != "Bearer #{@expected_token}"

      [200, { "Content-Type" => "application/json" }, "[]"]
    end
  end

  # A token provider that caches its token until it is invalidated, as the client credentials
  # provider does, and counts how often it asked for one.
  class CachingTokenProvider
    attr_reader :token_requests

    def initialize(issue)
      @issue = issue
      @mutex = Mutex.new
      @token_requests = 0
    end

    def access_token
      @mutex.synchronize do
        if @token.nil?
          @token_requests += 1
          @token = @issue.call
        end
        @token
      end
    end

    def invalidate
      @mutex.synchronize { @token = nil }
    end
  end

  def flaky(status, failures)
    FlakyTransport.new(status, failures)
  end

  def quick_retry
    EasySsf::RetryOptions.new(max_retries: 2, initial_backoff: 0.001, max_backoff: 0.005)
  end

  def fixed_token(token = ACCESS_TOKEN)
    EasySsf::AuthorizerFunc.new { |request| request.headers["Authorization"] = "Bearer #{token}" }
  end

  # A call to the transmitter as the stream client makes it.
  def exchange(transport, authorizer: nil, retry_options: EasySsf::RetryOptions.new, path: "/ssf/streams",
               endpoint: EasySsf::Endpoint::CONFIGURATION, sleep: Kernel.method(:sleep))
    EasySsf.exchange(transport.client, "GET", "#{ISSUER}#{path}", authorizer: authorizer,
                                                                  retry_options: retry_options, endpoint: endpoint,
                                                                  sleep: sleep)
  end

  # A stream client whose management calls reach the transport; the endpoints are the ones of a
  # test transmitter, which the transport answers whatever their URL.
  def stream_client(transport, authorizer: fixed_token, retry_options: nil)
    transmitter = EasySsf::Testing::TestTransmitter.new
    resolver = EasySsf::MetadataResolver.new(transmitter.issuer, nil, transmitter.client)
    EasySsf::StreamClient.new(resolver, transport.client, authorizer: authorizer, retry_options: retry_options)
  end

  def test_retries_management_call_that_fails_with_503 # rubocop:disable Naming/VariableNumber -- the name of the other ports
    transport = flaky(503, 2)
    response = exchange(transport, authorizer: fixed_token, retry_options: quick_retry)

    assert_equal 200, response.status
    assert_equal 3, transport.attempts
  end

  def test_retries_management_call_that_fails_with_connection_error
    transport = flaky(0, 1)
    response = exchange(transport, authorizer: fixed_token, retry_options: quick_retry)

    assert_equal 200, response.status
    assert_equal 2, transport.attempts
  end

  def test_gives_up_after_max_retries
    transport = flaky(502, 10)
    raised = assert_raises(EasySsf::StreamError) { stream_client(transport, retry_options: quick_retry).streams }

    assert_equal 502, raised.status
    assert_equal 502, EasySsf.stream_status_of(raised)
    assert_equal 3, transport.attempts
  end

  # not in the Python suite: the last error is raised when every try failed to connect
  def test_raises_the_last_connection_error_after_max_retries
    transport = flaky(0, 10)

    assert_raises(Faraday::ConnectionFailed) { exchange(transport, retry_options: quick_retry) }
    assert_equal 3, transport.attempts
  end

  def test_does_not_retry_client_errors
    transport = flaky(400, 10)
    raised = assert_raises(EasySsf::StreamError) { stream_client(transport, retry_options: quick_retry).streams }

    assert_equal 400, raised.status
    assert_equal 1, transport.attempts
  end

  # not in the Python suite: an error that is not a connection error is raised as it is
  def test_does_not_retry_other_errors
    attempts = 0
    error = assert_raises(ArgumentError) do
      EasySsf.retrying(quick_retry) do
        attempts += 1
        raise ArgumentError, "a bug"
      end
    end

    assert_equal "a bug", error.message
    assert_equal 1, attempts
  end

  def test_does_not_retry_without_retry_options
    transport = flaky(503, 1)
    raised = assert_raises(EasySsf::StreamError) { stream_client(transport).streams }

    assert_equal 503, EasySsf.stream_status_of(raised)
    assert_equal 1, transport.attempts
  end

  # Python measures the time the call took; here the sleeper is given and records what it is
  # asked to wait, so that the test neither waits nor depends on the load of the machine
  def test_retry_waits_for_retry_after_capped_at_max_backoff
    transport = flaky(429, 1)
    transport.headers["Retry-After"] = "3600"
    retry_options = EasySsf::RetryOptions.new(max_retries: 1, initial_backoff: 0.001, max_backoff: 0.02)
    waits = []
    response = exchange(transport, authorizer: fixed_token, retry_options: retry_options, sleep: ->(s) { waits << s })

    assert_equal 200, response.status
    assert_equal [0.02], waits
    assert_equal 2, transport.attempts
  end

  # not in the Python suite: the delay doubles up to the longest one, and starts at a quarter of
  # a second when none is given
  def test_retry_backoff_doubles_up_to_max_backoff
    waits = []
    failing = -> { Response.new(503, {}, "") }
    options = EasySsf::RetryOptions.new(max_retries: 4, initial_backoff: 1, max_backoff: 5)

    assert_equal 503, EasySsf.retrying(options, failing, sleep: ->(s) { waits << s }).status
    assert_equal [1, 2, 4, 5], waits

    waits.clear
    EasySsf.retrying(EasySsf::RetryOptions.new(max_retries: 3), failing, sleep: ->(s) { waits << s })

    assert_equal [0.25, 0.5, 1.0], waits
  end

  # Python cancels the calling task, which plays the cancelled context of the Go port. A thread is
  # not cancelled: the caller passes a wait its +stop+ interrupts, and a sleeper that returns
  # +false+ (or raises) ends the retries at once.
  def test_retry_stops_when_the_context_is_cancelled
    transport = flaky(503, 10)
    retry_options = EasySsf::RetryOptions.new(max_retries: 10, initial_backoff: 3600, max_backoff: 3600)
    waits = []
    stopped = lambda do |seconds|
      waits << seconds
      false
    end
    response = exchange(transport, authorizer: fixed_token, retry_options: retry_options, sleep: stopped)

    assert_equal 503, response.status
    assert_equal [3600], waits
    assert_equal 1, transport.attempts

    transport = flaky(0, 10)

    assert_raises(Faraday::ConnectionFailed) { exchange(transport, retry_options: retry_options, sleep: stopped) }
    assert_equal 1, transport.attempts

    transport = flaky(503, 10)
    interrupted = Class.new(StandardError)

    assert_raises(interrupted) do
      exchange(transport, retry_options: retry_options, sleep: ->(_) { raise interrupted })
    end
    assert_equal 1, transport.attempts
  end

  # Python fetches the metadata through the +MetadataResolver+ and the keys through the
  # +HttpJwkSetSource+; here both are plain calls marked with their endpoint
  def test_metadata_and_keys_are_fetched_again_after_transient_failure
    transport = flaky(504, 1)
    response = exchange(transport, retry_options: quick_retry, path: "/.well-known/ssf-configuration",
                                   endpoint: EasySsf::Endpoint::METADATA)

    assert_equal 200, response.status
    assert_equal 2, transport.attempts
    assert_equal EasySsf::Endpoint::METADATA, transport.requests.last.endpoint

    transport.attempts = 0
    transport.failures = 1
    exchange(transport, retry_options: quick_retry, path: "/jwks", endpoint: EasySsf::Endpoint::JWKS)

    assert_equal 2, transport.attempts
    assert_equal "application/json", transport.requests.last.headers["Accept"]
    assert_equal EasySsf::Endpoint::JWKS, transport.requests.last.endpoint
  end

  def test_static_headers_are_sent_with_every_call
    transport = flaky(0, 0)
    exchange(transport, authorizer: EasySsf::StaticHeaders.new({ "X-Api-Key" => "k3y" }),
                        path: "/.well-known/ssf-configuration", endpoint: EasySsf::Endpoint::METADATA)
    exchange(transport,
             authorizer: EasySsf::Authorizers.new(EasySsf::StaticHeaders.new({ "X-Api-Key" => "k3y" }), fixed_token))

    assert_equal 2, transport.requests.size
    transport.requests.each do |request|
      assert_equal "k3y", request.headers["X-Api-Key"], "#{request.http_method} #{request.url} lacks the header"
    end
    assert_nil transport.requests[0].headers["Authorization"]
    assert_equal "Bearer #{ACCESS_TOKEN}", transport.requests[1].headers["Authorization"]
  end

  def test_endpoint_headers_reach_only_their_endpoint
    transport = flaky(0, 0)
    authorizer = EasySsf::Authorizers.new(
      EasySsf::EndpointHeaders.new({ EasySsf::Endpoint::STATUS => { "X-Status" => "yes" } }), fixed_token
    )
    exchange(transport, authorizer: authorizer, path: "/.well-known/ssf-configuration",
                        endpoint: EasySsf::Endpoint::METADATA)
    exchange(transport, authorizer: authorizer)
    exchange(transport, authorizer: authorizer, path: "/ssf/status", endpoint: EasySsf::Endpoint::STATUS)
    exchange(transport, authorizer: authorizer, path: "/ssf/other", endpoint: nil)
    with_header = transport.requests.select { |request| request.headers["X-Status"] }.map { |r| r.url.path }

    assert_equal ["/ssf/status"], with_header
  end

  def test_authorizer_chain_invalidates_the_token_on_401 # rubocop:disable Naming/VariableNumber -- the name of the other ports
    transport = flaky(0, 0)
    transport.expected_token = "token-1"
    provider = CachingTokenProvider.new(-> { transport.expected_token })
    authorizer = EasySsf::Authorizers.new(
      EasySsf::StaticHeaders.new({ "X-Tenant" => "acme" }), EasySsf::BearerToken.of(provider)
    )

    assert_equal 200, exchange(transport, authorizer: authorizer).status
    assert_equal 1, provider.token_requests

    # the access tokens issued so far expire
    transport.expected_token = "token-2"

    assert_equal 200, exchange(transport, authorizer: authorizer).status
    assert_equal 2, provider.token_requests
    assert_equal 3, transport.attempts, "one call, then one answered with 401 and its repetition"
    assert_equal "acme", transport.requests.last.headers["X-Tenant"]
  end

  # not in the Python suite: without something to invalidate, a 401 is the answer
  def test_401_is_returned_when_the_authorizer_caches_no_token
    transport = flaky(0, 0)
    transport.expected_token = "another"
    authorizer = EasySsf::Authorizers.new(EasySsf::StaticHeaders.new({}), fixed_token)

    refute EasySsf.invalidate_token(nil)
    refute EasySsf.invalidate_token(fixed_token)
    # a chain always takes the invalidation and passes it on to whoever caches a token
    assert EasySsf.invalidate_token(authorizer)
    assert_equal 401, exchange(transport, authorizer: fixed_token).status
    assert_equal 1, transport.attempts
  end

  def test_authorizer_func_sees_the_endpoint
    transport = flaky(0, 0)
    seen = []
    record = EasySsf::AuthorizerFunc.new(->(request) { seen << EasySsf.endpoint_of(request) })
    exchange(transport, authorizer: record, path: "/.well-known/ssf-configuration",
                        endpoint: EasySsf::Endpoint::METADATA)
    exchange(transport, authorizer: EasySsf::Authorizers.new(record, fixed_token))

    assert_equal [EasySsf::Endpoint::METADATA, EasySsf::Endpoint::CONFIGURATION], seen
  end

  # test_async_authorizer_func_is_awaited of the Python suite has no counterpart: there is no
  # async function to tell from a sync one. What remains of it: a callable is an authorizer
  # wherever the library takes one.
  def test_callable_is_an_authorizer
    transport = flaky(0, 0)
    transport.expected_token = ACCESS_TOKEN
    authorize = ->(request) { request.headers["Authorization"] = "Bearer #{ACCESS_TOKEN}" }

    assert_equal 200, exchange(transport, authorizer: EasySsf.as_authorizer(authorize)).status
    assert_equal 200, exchange(transport, authorizer: EasySsf::Authorizers.new(nil, authorize)).status
    assert_equal 200, exchange(transport, authorizer: EasySsf::BearerToken.of(authorize)).status
    assert_respond_to EasySsf::AuthorizerFunc.new(authorize), :authorize
    assert_kind_of EasySsf::Authorizer, EasySsf::AuthorizerFunc.new(&authorize)
    assert_kind_of EasySsf::NoAuthorization, EasySsf.as_authorizer(nil)
    assert_raises(ArgumentError) { EasySsf.as_authorizer("Bearer token") }
    assert_raises(ArgumentError) { EasySsf::AuthorizerFunc.new }
  end

  def test_bearer_token_of_a_provider_without_token_sends_nothing
    [nil, ""].each do |token|
      empty = Struct.new(:access_token).new(token)
      transport = flaky(0, 0)
      exchange(transport, authorizer: EasySsf::BearerToken.of(empty), endpoint: EasySsf::Endpoint::METADATA)

      refute transport.requests[0].headers.key?("Authorization")
    end
  end

  # not in the Python suite, which covers the factory through the stream client and the poller
  def test_bearer_token_of_returns_an_authorizer_for_whatever_it_is_given
    provider = Struct.new(:access_token).new("t0k3n")
    authorizer = fixed_token

    assert_kind_of EasySsf::NoAuthorization, EasySsf::BearerToken.of(nil)
    assert_same authorizer, EasySsf::BearerToken.of(authorizer)
    assert_kind_of EasySsf::BearerToken, EasySsf::BearerToken.of(provider)
    assert_raises(ArgumentError) { EasySsf::BearerToken.of("t0k3n") }
    assert_raises(ArgumentError) { EasySsf::BearerToken.new(nil) }

    request = Faraday::Request.create(:get)
    request.headers = Faraday::Utils::Headers.new
    EasySsf::BearerToken.of(provider).authorize(request)

    assert_equal "Bearer t0k3n", request.headers["authorization"]
  end

  # Python makes the token endpoint of the test transmitter unavailable; here the provider fails
  # by itself and counts how often it was asked
  def test_token_provider_failure_is_reported_as_unavailable
    transport = flaky(0, 0)
    attempts = 0
    provider = Object.new
    provider.define_singleton_method(:access_token) do
      attempts += 1
      raise EasySsf::TransmitterUnavailableError, "the token endpoint answered with status 503"
    end
    raised = assert_raises(EasySsf::StreamError) do
      stream_client(transport, authorizer: provider, retry_options: quick_retry).streams
    end

    assert_equal 0, EasySsf.stream_status_of(raised)
    refute_nil EasySsf::TransmitterUnavailableError.of(raised)
    assert_equal 3, attempts, "a call that could not be authorized is tried again"
    assert_equal 0, transport.attempts
  end

  def test_configured_headers_are_sent_to_the_transmitter
    # the Python test wraps the transport of the test transmitter; here the interceptor of its
    # in-process client records the requests and lets them through
    transmitter = EasySsf::Testing::TestTransmitter.new
    requests = []
    client = EasySsf::Testing.client_for(transmitter) do |request|
      requests << request
      nil
    end
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.transmitter_access_token = EasySsf::Testing::ACCESS_TOKEN
    config.headers = { "X-Api-Key" => "k3y" }
    config.expected_audience = EasySsf::Testing::AUDIENCE
    config.push.expected_auth_header = "Bearer s3cr3t"
    receiver = EasySsf::Receiver.new(config, http_client: client, logger: Logger.new(File::NULL))
    stream_client = receiver.transmitters[0].stream_client

    refute_nil stream_client
    stream_client.streams

    assert_equal 2, requests.size, "metadata and the configuration endpoint"
    requests.each { |request| assert_equal "k3y", request.header("X-Api-Key"), "#{request.url} lacks the header" }
    assert_equal "Bearer #{EasySsf::Testing::ACCESS_TOKEN}", requests[1].header("Authorization")
    assert_nil requests[0].header("Authorization"), "the metadata is fetched without the token"
  end

  def test_retry_options_from_config_and_defaults
    options = EasySsf::RetryOptions.from_config(EasySsf::RetryConfig.new)

    assert_equal EasySsf.default_retry_options, options
    assert_equal 2, options.max_retries
    assert_in_delta 0.25, options.initial_backoff
    assert_equal 5, options.max_backoff
    [408, 429, 500, 502, 503, 504].each { |status| assert options.retryable?(status), "#{status} is tried again" }
    refute options.retryable?(400)
    refute options.retryable?(401)

    custom = EasySsf::RetryOptions.new(max_retries: 1, retryable_statuses: [418])

    assert custom.retryable?(418)
    refute custom.retryable?(503)
    assert_predicate custom.retryable_statuses, :frozen?
    assert_equal 0, EasySsf::RetryOptions.new.max_retries
    assert_predicate EasySsf::RetryOptions.new, :frozen?
  end

  def test_retry_after_reads_seconds_and_http_dates
    response = lambda do |value|
      Response.new(429, Faraday::Utils::Headers.new(value.nil? ? {} : { "Retry-After" => value }), "")
    end
    now = Time.utc(2026, 1, 1, 12, 0, 0)

    assert_nil EasySsf.retry_after(response.call(nil))
    assert_nil EasySsf.retry_after(response.call(""))
    assert_equal 120, EasySsf.retry_after(response.call("120"))
    assert_equal 5, EasySsf.retry_after(response.call(" 5 "))
    assert_nil EasySsf.retry_after(response.call("-1"))
    assert_nil EasySsf.retry_after(response.call("soon"))
    assert_equal 90, EasySsf.retry_after(response.call("Thu, 01 Jan 2026 12:01:30 GMT"), now: now)
    assert_equal 0, EasySsf.retry_after(response.call("Thu, 01 Jan 2026 11:00:00 GMT"), now: now)
    # a response whose headers are a plain Hash, in whatever case
    assert_equal 7, EasySsf.retry_after(Response.new(429, { "retry-after" => "7" }, ""))
    assert_nil EasySsf.retry_after(Response.new(429, {}, ""))
  end

  # not in the Python suite: the marker lives in the context of the request, which a request
  # shares with its connection until it is marked
  def test_endpoint_marker_is_kept_in_the_request_context
    client = Faraday.new(request: { context: { "other" => 1 } })
    request = client.build_request(:get)

    assert_nil EasySsf.endpoint_of(request)
    assert_same request, EasySsf.with_endpoint(request, EasySsf::Endpoint::POLL)
    assert_equal EasySsf::Endpoint::POLL, EasySsf.endpoint_of(request)
    assert_equal({ "other" => 1, EasySsf::ENDPOINT_EXTENSION => "poll" }, request.options.context)
    assert_equal({ "other" => 1 }, client.options.context)
    assert_nil EasySsf.endpoint_of(client.build_request(:get))
    assert_nil EasySsf.endpoint_of(EasySsf.with_endpoint(Faraday::Request.create(:get), nil))
    assert_nil EasySsf.endpoint_of(Object.new)
  end

  # not in the Python suite: secrets do not appear in inspect
  def test_inspect_names_headers_without_their_values
    static = EasySsf::StaticHeaders.new({ "X-Api-Key" => "k3y" })
    by_endpoint = EasySsf::EndpointHeaders.new({ EasySsf::Endpoint::STATUS => { "X-Status" => "s3cr3t" } })

    assert_equal 'StaticHeaders(["X-Api-Key"])', static.inspect
    assert_equal 'EndpointHeaders(["status"])', by_endpoint.inspect
    assert_equal "Authorizers(#{static.inspect}, #{by_endpoint.inspect})",
                 EasySsf::Authorizers.of([static, nil, by_endpoint]).inspect
    assert_equal({ "X-Api-Key" => "k3y" }, static.headers)
    assert_equal 2, EasySsf::Authorizers.new(static, nil, by_endpoint).authorizers.size
  end
end
