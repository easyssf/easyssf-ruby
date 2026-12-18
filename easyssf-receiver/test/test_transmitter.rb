# frozen_string_literal: true

require "test_helper"
require "logger"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# SsfTransmittersTests and SsfTransmitterTests of the Java library, +receiver/transmitter_test.go+
# of the Go port, +tests/test_transmitter.py+ of the Python port: the URI policy, the metadata
# locations, redirects, the client credentials token provider, and the transmitters of a
# configured receiver.
class TransmitterTest < Minitest::Test
  include EasySsf
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  METADATA_PATH = "/.well-known/ssf-configuration/realms/test"

  def test_inserts_well_known_path_between_host_and_issuer_path
    assert_equal(
      [
        "https://idp.example/.well-known/ssf-configuration/realms/demo",
        "https://idp.example/realms/demo/.well-known/ssf-configuration"
      ],
      EasySsf.derive_metadata_urls("https://idp.example/realms/demo/")
    )
    assert_equal ["https://idp.example/.well-known/ssf-configuration"],
                 EasySsf.derive_metadata_urls("https://idp.example")
    # not in the Python suite: the port of the issuer stays
    assert_equal "https://idp.example:8443/.well-known/ssf-configuration/t",
                 EasySsf.derive_metadata_urls("https://idp.example:8443/t").first
    ["/realms/demo", "idp.example"].each do |relative|
      assert_raises(UriPolicyError) { EasySsf.derive_metadata_urls(relative) }
    end
  end

  def test_uri_policy_requires_https_except_on_loopback
    policy = UriPolicy.new

    assert_equal "/realms/demo", policy.check_issuer("https://idp.example/realms/demo").path
    error = assert_raises(UriPolicyError) { policy.check_issuer("http://idp.example/realms/demo") }
    assert_match(/must use https/, error.message)
    [
      "http://localhost:8080/realms/demo", "http://127.0.0.1:8080/x", "http://[::1]:8080/x", "http://app.localhost/x"
    ].each { |issuer| policy.check_issuer(issuer) }
    insecure = UriPolicy.new(allow_insecure_http: true)
    insecure.check_issuer("http://idp.example/realms/demo")
    assert_raises(UriPolicyError) { insecure.check_issuer("ftp://idp.example/realms/demo") }
    [
      "https://idp.example/x?y=1", "https://idp.example/x#frag", "https://", "mailto:alice@example.com", "not a uri"
    ].each do |bad|
      assert_raises(UriPolicyError, bad) { policy.check_issuer(bad) }
    end
    # endpoints follow the same rules but may have a query
    policy.check_endpoint("https://idp.example/jwks?x=1", "The JWK Set URL")
    error = assert_raises(UriPolicyError) { policy.check_endpoint("https://idp.example/jwks#f", "The JWK Set URL") }
    assert_match(/fragment/, error.message)
    assert_raises(UriPolicyError) { policy.check_endpoint("http://idp.example/jwks", "The JWK Set URL") }
    policy.check_endpoint("http://localhost/jwks", "The JWK Set URL")
    # a policy error is a ValueError as well in Python; here it is an EasySsf::Error with the bare message
    error = assert_raises(EasySsf::Error) { policy.check_endpoint("http://idp.example/jwks", "The JWK Set URL") }
    assert_equal "The JWK Set URL must use https: http://idp.example/jwks", error.message
  end

  def test_metadata_resolver_checks_issuer_and_metadata_url
    transmitter = TestTransmitter.new

    assert_raises(UriPolicyError) do
      MetadataResolver.new("http://idp.example", nil, transmitter.client, policy: UriPolicy.new)
    end
    assert_raises(UriPolicyError) do
      MetadataResolver.new(transmitter.issuer, "http://idp.example/meta", transmitter.client, policy: UriPolicy.new)
    end
    resolver = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)

    assert_equal EasySsf.derive_metadata_urls(transmitter.issuer), resolver.metadata_urls
    assert_nil resolver.resolved
    explicit = MetadataResolver.new(transmitter.issuer, "https://transmitter.example/meta", transmitter.client)

    assert_equal ["https://transmitter.example/meta"], explicit.metadata_urls
  end

  def test_metadata_is_resolved_once_and_cached
    transmitter = TestTransmitter.new
    resolver = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)
    metadata = resolver.resolve

    assert_equal transmitter.issuer, metadata.issuer
    assert_equal transmitter.jwks_url, metadata.jwks_uri
    assert_same metadata, resolver.resolved
    assert_same metadata, resolver.resolve
    assert_equal 1, transmitter.requests
  end

  def test_metadata_resolution_fails_as_unavailable_and_is_tried_again_later
    transmitter = TestTransmitter.new
    transmitter.remove_document(METADATA_PATH)
    resolver = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/could not resolve SSF transmitter metadata/, error.message)
    assert_nil resolver.resolved
    transmitter.publish_metadata(EasySsf::Testing::MetadataLocation::SSF)

    assert_equal transmitter.issuer, resolver.resolve.issuer
  end

  # not in the Python suite, which has it in its stream tests: the location under the issuer path
  def test_metadata_is_found_at_the_oidc_style_location
    transmitter = TestTransmitter.with_metadata(:oidc_style)
    resolver = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)

    assert_equal transmitter.issuer, resolver.resolve.issuer
    assert_equal 2, transmitter.requests
  end

  def test_metadata_with_another_issuer_is_refused
    transmitter = TestTransmitter.new
    transmitter.publish_document(
      METADATA_PATH, %({"issuer": "https://other.example", "jwks_uri": "#{transmitter.jwks_url}"})
    )
    resolver = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/does not match/, error.message)
  end

  def test_metadata_with_insecure_endpoint_is_refused_unless_allowed
    transmitter = TestTransmitter.new
    transmitter.publish_document(
      METADATA_PATH, %({"issuer": "#{transmitter.issuer}", "jwks_uri": "http://transmitter.example/jwks"})
    )
    strict = MetadataResolver.new(transmitter.issuer, nil, transmitter.client)
    error = assert_raises(TransmitterUnavailableError) { strict.resolve }

    assert_match(/jwks_uri must use https/, error.message)
    log = StringIO.new
    lenient = MetadataResolver.new(
      transmitter.issuer, nil, transmitter.client,
      policy: UriPolicy.new(allow_insecure_http: true), logger: Logger.new(log)
    )

    assert_equal "http://transmitter.example/jwks", lenient.resolve.jwks_uri
    assert_match(/without TLS/, log.string)
  end

  def test_client_credentials_token_is_cached_until_shortly_before_it_expires
    test = TestTransmitter.new
    clock = EasySsf::Testing::ManualClock.new
    options = EasySsf.default_client_credentials_options.with(clock: clock, scopes: ["ssf.read"])
    provider = ClientCredentialsTokenProvider.new(
      test.client, test.token_url, EasySsf::Testing::CLIENT_ID, EasySsf::Testing::CLIENT_SECRET, options: options
    )

    assert_equal EasySsf::Testing::ACCESS_TOKEN, provider.access_token
    # the transmitter issues tokens for 300 seconds, renewed 30 seconds ahead
    clock.advance(260)
    provider.access_token

    assert_equal 1, test.token_requests, "cached"
    clock.advance(20)
    provider.access_token

    assert_equal 2, test.token_requests, "renewed ahead of the expiry"
    provider.invalidate
    provider.access_token

    assert_equal 3, test.token_requests, "invalidated"
    # client_secret_post and wrong credentials
    options = options.with(authenticate_with_request_body: true)
    post = ClientCredentialsTokenProvider.new(
      test.client, test.token_url, EasySsf::Testing::CLIENT_ID, EasySsf::Testing::CLIENT_SECRET, options: options
    )

    assert_equal EasySsf::Testing::ACCESS_TOKEN, post.access_token
    wrong = ClientCredentialsTokenProvider.new(
      test.client, test.token_url, EasySsf::Testing::CLIENT_ID, "nope", options: options
    )
    assert_raises(TransmitterUnavailableError) { wrong.access_token }
    refute_includes wrong.inspect, "nope"
    refute_includes provider.inspect, EasySsf::Testing::CLIENT_SECRET
    refute_includes provider.inspect, EasySsf::Testing::ACCESS_TOKEN
  end

  def test_token_provider_reports_unreachable_token_endpoint_as_unavailable
    test = TestTransmitter.new
    provider = ClientCredentialsTokenProvider.new(
      test.client, "https://nowhere.example/token", EasySsf::Testing::CLIENT_ID, EasySsf::Testing::CLIENT_SECRET
    )
    error = assert_raises(TransmitterUnavailableError) { provider.access_token }

    assert_kind_of Faraday::ConnectionFailed, error.cause
    test.set_available(false)
    unavailable = ClientCredentialsTokenProvider.new(
      test.client, test.token_url, EasySsf::Testing::CLIENT_ID, EasySsf::Testing::CLIENT_SECRET
    )
    error = assert_raises(TransmitterUnavailableError) { unavailable.access_token }

    assert_match(/503/, error.message)
  end

  # not in the Python suite: the request the token endpoint sees, the credentials form-urlencoded
  # before basic authentication (RFC 6749, section 2.3.1), and a token that is used by several
  # threads is requested once
  def test_client_credentials_request_and_concurrent_callers
    requests = []
    client = EasySsf::Testing.client_for do |request|
      requests << request
      sleep(0.005)
      EasySsf::Testing::Response.json(200, { "access_token" => "t-#{requests.size}", "expires_in" => 8 })
    end
    clock = EasySsf::Testing::ManualClock.new
    options = ClientCredentialsOptions.new(
      scopes: %w[a b], additional_parameters: { "audience" => "x y", "scope" => "ignored" }, clock: clock
    )
    provider = ClientCredentialsTokenProvider.new(client, "https://idp.example/token", "id:1", "s3cr&t /",
                                                  options: options)
    tokens = Array.new(4) { Thread.new { provider.access_token } }.map(&:value)

    assert_equal ["t-1"], tokens.uniq
    assert_equal 1, requests.size
    request = requests.first

    assert_equal "POST", request.http_method
    assert_equal Endpoint::TOKEN, request.context[ENDPOINT_EXTENSION]
    assert_equal "application/x-www-form-urlencoded", request.headers["Content-Type"]
    assert_equal "Basic #{["id%3A1:s3cr%26t+%2F"].pack("m0")}", request.headers["Authorization"]
    assert_equal({ "grant_type" => "client_credentials", "scope" => "a b", "audience" => "x y" },
                 URI.decode_www_form(request.body).to_h)
    # a token of 8 seconds is renewed a quarter of its lifetime ahead, not 30 seconds
    clock.advance(5)

    assert_equal "t-1", provider.access_token
    clock.advance(1)

    assert_equal "t-2", provider.access_token
    assert_equal "t-2", FixedToken.new("t-2").access_token
    assert_nil FixedToken.new("").access_token
    assert_nil NoToken.new.access_token
    assert_equal "FixedToken(...)", FixedToken.new("secret").inspect
    assert_same provider, BearerToken.of(provider)
  end

  # -- redirects --------------------------------------------------------------------------------------

  # A client that answers requests under /redirect/ with a 302 to the location the query names;
  # everything else goes to the transmitter.
  def redirecting(transmitter)
    EasySsf::Testing.client_for(transmitter) do |request|
      next unless request.path.start_with?("/redirect/")

      EasySsf::Testing::Response.new(302, { "Location" => request.params["to"] || "" })
    end
  end

  def redirecting_resolver(transmitter, to, policy, origin: "https://transmitter.example")
    metadata_url = "#{origin}/redirect/metadata?to=#{URI.encode_www_form_component(to)}"
    MetadataResolver.new(transmitter.issuer, metadata_url, redirecting(transmitter), policy: policy)
  end

  def test_follows_redirect_to_the_same_host_over_https
    transmitter = TestTransmitter.new
    resolver = redirecting_resolver(transmitter, "https://transmitter.example#{METADATA_PATH}", UriPolicy.new)

    assert_equal transmitter.issuer, resolver.resolve.issuer
  end

  def test_refuses_redirect_from_https_to_http
    transmitter = TestTransmitter.new
    resolver = redirecting_resolver(transmitter, "http://transmitter.example#{METADATA_PATH}", UriPolicy.new)
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/another origin/, error.message)
  end

  def test_redirect_stays_within_the_origin
    policy = UriPolicy.new(allow_insecure_http: true)
    [
      ["https://transmitter.example/a", "https://transmitter.example/b", true],
      ["https://transmitter.example:443/a", "https://transmitter.example/b", true],
      ["https://transmitter.example/a", "https://transmitter.example:443/b", true],
      ["https://transmitter.example/a", "https://TRANSMITTER.example/b", true],
      ["http://transmitter.example:8080/a", "http://transmitter.example:8080/b", true],
      ["https://transmitter.example/a", "https://transmitter.example:8443/b", false],
      ["https://transmitter.example:8443/a", "https://transmitter.example/b", false],
      ["https://transmitter.example/a", "http://transmitter.example/b", false],
      ["http://transmitter.example/a", "https://transmitter.example/b", false],
      ["https://transmitter.example/a", "https://other.example/b", false],
      ["https://transmitter.example/a", "https://sub.transmitter.example/b", false]
    ].each do |from, to, followed|
      was_followed = begin
        policy.check_redirect(to, from)
        true
      rescue UriPolicyError
        false
      end

      assert_equal followed, was_followed, "#{from} -> #{to}: followed #{was_followed}, want #{followed}"
    end
    error = assert_raises(UriPolicyError) do
      policy.check_redirect("https://transmitter.example/b", "https://transmitter.example/a", followed: 10)
    end
    assert_match(/more than/, error.message)
    assert UriPolicy.same_origin?("https://a.example", "https://a.example:443/x")
    # the port is an Integer here, and nil where Python has ""
    assert_equal 443, UriPolicy.effective_port("https://a.example")
    assert_equal 80, UriPolicy.effective_port("http://a.example")
    assert_equal 8080, UriPolicy.effective_port("http://a.example:8080")
    assert_nil UriPolicy.effective_port("ftp://a.example")
    assert UriPolicy.insecure?("http://a.example")
    refute UriPolicy.insecure?("https://a.example")
    assert UriPolicy.loopback?("http://[::1]:8080/x")
    refute UriPolicy.loopback?("http://a.example")
  end

  def test_host_that_merely_looks_like_loopback_must_use_https
    [
      "http://127.attacker.example/x", "http://127.0.0.1.attacker.example/x", "http://localhost.attacker.example/x",
      "http://xlocalhost/x", "http://127/x", "http://[::2]/x", "http://10.0.0.1/x"
    ].each do |url|
      # 127.attacker.example resolves wherever its owner points it: no exemption from https
      refute UriPolicy.loopback?(url), "#{url} is not loopback"
      error = assert_raises(UriPolicyError, url) { UriPolicy.new.check_issuer(url) }
      assert_match(/must use https/, error.message)
    end
  end

  def test_loopback_addresses_are_exempt_from_https
    [
      "http://127.0.0.1/x", "http://127.255.255.254:8080/x", "http://[::1]/x", "http://[0:0:0:0:0:0:0:1]/x",
      "http://LOCALHOST/x", "http://app.localhost/x"
    ].each do |url|
      assert UriPolicy.loopback?(url), "#{url} is loopback"
      UriPolicy.new.check_issuer(url)
    end
  end

  def test_refuses_redirect_to_another_port_of_the_same_host
    transmitter = TestTransmitter.new
    resolver = redirecting_resolver(transmitter, "https://transmitter.example:8443#{METADATA_PATH}", UriPolicy.new)
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/another origin/, error.message)
  end

  def test_follows_redirect_from_the_explicit_default_port
    transmitter = TestTransmitter.new
    resolver = redirecting_resolver(
      transmitter, "https://transmitter.example#{METADATA_PATH}", UriPolicy.new,
      origin: "https://transmitter.example:443"
    )

    assert_equal transmitter.issuer, resolver.resolve.issuer
  end

  def test_refuses_redirect_to_another_host
    transmitter = TestTransmitter.new
    resolver = redirecting_resolver(
      transmitter, "https://other.example#{METADATA_PATH}", UriPolicy.new(allow_insecure_http: true)
    )
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/another origin/, error.message)
  end

  # Python gives the receiver a client that would follow every redirect itself
  # (+follow_redirects=True+) and checks that the receiver never lets it and does not change it. A
  # Faraday connection follows redirects only with a middleware the receiver has no say about.
  # What remains: what a call sets for its request (the timeout, the endpoint, the streaming of
  # the response, the query) does not reach the connection of the caller.
  def test_redirect_check_ignores_the_clients_own_policy
    transmitter = TestTransmitter.new
    client = redirecting(transmitter)
    client.options.context = { "mine" => true }
    metadata_url = "https://transmitter.example/redirect/metadata?to=" \
                   "#{URI.encode_www_form_component("http://transmitter.example#{METADATA_PATH}")}"
    resolver = MetadataResolver.new(transmitter.issuer, metadata_url, client, policy: UriPolicy.new)
    error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

    assert_match(/another origin/, error.message)
    assert_nil client.options.timeout, "the caller's client was changed"
    assert_nil client.options.on_data, "the caller's client was changed"
    assert_nil client.options.params_encoder, "the caller's client was changed"
    assert_equal({ "mine" => true }, client.options.context, "the caller's client was changed")
  end

  def test_stream_management_calls_refuse_redirect_to_http
    transmitter = TestTransmitter.new
    client = redirecting(transmitter)
    # the configuration endpoint of the metadata redirects to http
    configuration_endpoint = "https://transmitter.example/redirect/streams?to=" \
                             "#{URI.encode_www_form_component("http://transmitter.example/realms/test/ssf/streams")}"
    transmitter.publish_document(
      METADATA_PATH,
      JSON.generate(
        {
          "issuer" => transmitter.issuer, "jwks_uri" => transmitter.jwks_url, "spec_version" => SPEC_VERSION_1_0,
          "delivery_methods_supported" => [PUSH_URI], "configuration_endpoint" => configuration_endpoint
        }
      )
    )
    resolver = MetadataResolver.new(transmitter.issuer, nil, client, policy: UriPolicy.new)
    streams = StreamClient.new(resolver, client, authorizer: FixedToken.new(EasySsf::Testing::ACCESS_TOKEN))
    error = assert_raises(StreamError) { streams.streams }

    assert_match(/another origin/, error.message)
    refute_nil UriPolicyError.of(error)
  end

  # not in the Python suite, the part of the test above that needs no stream client: a management
  # call that is redirected to http is refused, with the token never leaving the origin
  def test_exchange_refuses_redirect_to_http
    transmitter = TestTransmitter.new
    seen = []
    client = EasySsf::Testing.client_for(transmitter) do |request|
      seen << request.url.to_s
      next unless request.path.start_with?("/redirect/")

      EasySsf::Testing::Response.new(307, { "Location" => "http://transmitter.example/realms/test/ssf/streams" })
    end
    error = assert_raises(UriPolicyError) do
      EasySsf.exchange(client, "POST", "https://transmitter.example/redirect/streams",
                       authorizer: FixedToken.new(EasySsf::Testing::ACCESS_TOKEN), json_body: "{}",
                       retry_options: EasySsf.default_retry_options, endpoint: Endpoint::CONFIGURATION)
    end

    assert_match(/another origin/, error.message)
    assert_equal ["https://transmitter.example/redirect/streams"], seen, "neither followed nor tried again"
  end

  # not in the Python suite, where httpx decides it: the method and the body of the request that
  # follows a redirect, a relative Location, and the authorizer that sees every request
  def test_redirect_rewrites_method_and_body_as_httpx_does
    [
      ["POST", 301, "GET", ""], ["POST", 302, "GET", ""], ["POST", 303, "GET", ""], ["POST", 307, "POST", "{}"],
      ["POST", 308, "POST", "{}"], ["PUT", 301, "PUT", "{}"], ["PUT", 302, "GET", ""], ["DELETE", 303, "GET", ""],
      ["PATCH", 307, "PATCH", "{}"], ["HEAD", 302, "HEAD", ""], ["GET", 301, "GET", ""]
    ].each do |method, status, expected_method, expected_body|
      requests = []
      client = EasySsf::Testing.client_for do |request|
        requests << request
        next EasySsf::Testing::Response.new(status, { "Location" => "../b/c?x=1" }, "moved") if request.path == "/a/a"

        EasySsf::Testing::Response.json(200, {})
      end
      authorized = 0
      response = EasySsf.send_request(
        client, method, "https://transmitter.example/a/a?y=2",
        authorizer: AuthorizerFunc.new { |request| request.headers["X-N"] = (authorized += 1).to_s },
        body: %w[GET HEAD].include?(method) ? nil : "{}", endpoint: Endpoint::STATUS
      )
      followed = requests.last

      assert_equal 200, response.status, "#{method} #{status}"
      assert_equal 2, requests.size, "#{method} #{status}"
      assert_equal "https://transmitter.example/b/c?x=1", followed.url.to_s, "#{method} #{status}"
      assert_equal expected_method, followed.http_method, "#{method} #{status}"
      assert_equal expected_body, followed.body, "#{method} #{status}"
      assert_equal "2", followed.headers["X-N"], "the redirected request is authorized again"
      assert_equal Endpoint::STATUS, followed.context[ENDPOINT_EXTENSION]
    end
  end

  # not in the Python suite: a 3xx without Location is an answer, a Location that is no URL is
  # refused, and no more than MAX_REDIRECTS redirects are followed
  def test_redirect_without_usable_location_and_redirect_loop
    requests = 0
    client = EasySsf::Testing.client_for do |request|
      requests += 1
      case request.path
      when "/none" then EasySsf::Testing::Response.new(302)
      when "/bad" then EasySsf::Testing::Response.new(302, { "Location" => "https://transmitter.example/a b" })
      else EasySsf::Testing::Response.new(302, { "Location" => "" })
      end
    end

    assert_equal 302, EasySsf.send_request(client, "GET", "https://transmitter.example/none").status
    assert_raises(UriPolicyError) { EasySsf.send_request(client, "GET", "https://transmitter.example/bad") }
    requests = 0
    error = assert_raises(UriPolicyError) { EasySsf.send_request(client, "GET", "https://transmitter.example/loop") }

    assert_match(/more than 10 times/, error.message)
    assert_equal MAX_REDIRECTS + 1, requests
  end

  # not in the Python suite, where +asyncio.timeout+ bounds the call: the timeout is the one of
  # the whole call, each request gets what is left of it, and a call out of time fails as a
  # timeout, which is tried again like any other
  def test_timeout_bounds_the_call_across_redirects
    timeouts = []
    client = EasySsf::Testing.client_for do |request|
      timeouts << request.timeout
      sleep(0.02)
      EasySsf::Testing::Response.new(302, { "Location" => "/next#{timeouts.size}" })
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(Faraday::TimeoutError) do
      EasySsf.send_request(client, "GET", "https://transmitter.example/start", timeout: 0.05)
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_operator elapsed, :<, 1
    assert_operator timeouts.size, :<=, 3
    assert_operator timeouts.first, :<=, 0.05
    assert_equal timeouts.sort.reverse, timeouts, "every request gets what is left of the timeout"

    timeouts.clear
    client = EasySsf::Testing.client_for do |request|
      timeouts << request.timeout
      EasySsf::Testing::Response.json(200, {})
    end
    EasySsf.send_request(client, "GET", "https://transmitter.example/x")
    EasySsf.send_request(client, "GET", "https://transmitter.example/x", timeout: 0)
    EasySsf.send_request(client, "GET", "https://transmitter.example/x", timeout: LONG_POLL_MARGIN + 30)

    assert_in_delta DEFAULT_HTTP_TIMEOUT, timeouts[0], 0.5
    assert_in_delta DEFAULT_HTTP_TIMEOUT, timeouts[1], 0.5
    assert_in_delta 40, timeouts[2], 0.5
  end

  # not in the Python suite: the URL reaches the transmitter as it is written, and the helpers
  # pass their sleeper on to the retries
  def test_query_is_sent_as_written_and_sleeper_is_passed_on
    urls = []
    client = EasySsf::Testing.client_for do |request|
      urls << request.url.to_s
      EasySsf::Testing::Response.new(urls.size.odd? ? 503 : 200, {}, "{}")
    end
    waits = []
    sleeper = ->(seconds) { waits << seconds }
    options = RetryOptions.new(max_retries: 1, initial_backoff: 7)
    url = "https://transmitter.example/poll?z=1&a=%20x+y&a=2&sig=a%2Fb"

    assert_equal 200, EasySsf.exchange(client, :post, url, retry_options: options, sleep: sleeper).status
    assert_equal "{}", EasySsf.get_json(client, url, retry_options: options, sleep: sleeper)
    assert_equal [url] * 4, urls
    assert_equal [7, 7], waits
    error = assert_raises(TransmitterUnavailableError) { EasySsf.get_json(client, url) }

    assert_match(/status 503/, error.message)
    response = HttpResponse.new(204, { "retry-after" => "3" }, "caf\xC3\xA9 \xFF".b)

    assert_predicate response, :successful?
    assert_equal "café �", response.text
    assert_equal "3", response.header("Retry-After")
    assert_equal 3, EasySsf.retry_after(response)
  end

  # -- the Transmitter --------------------------------------------------------------------------------

  def test_transmitter_reports_its_health_from_what_it_knows
    test = TestTransmitter.new
    resolver = MetadataResolver.new(test.issuer, nil, test.client)
    transmitter = Transmitter.new(
      name: "default", issuer: test.issuer, metadata: resolver, push_authorization_header: "Bearer x"
    )

    assert_equal "default (#{test.issuer})", transmitter.to_s
    refute_includes transmitter.inspect, "Bearer x"
    assert_empty transmitter.critical_subject_members
    health = transmitter.health

    assert_same HealthStatus::DEGRADED, health.status
    assert_equal "push", health.delivery
    refute health.metadata_resolved
    resolver.resolve
    health = transmitter.health

    assert_same HealthStatus::HEALTHY, health.status
    assert health.metadata_resolved
    assert_equal test.jwks_url, health.jwks_uri
    assert_equal "healthy", health.to_mapping["status"]
    assert_equal(
      {
        "status" => "healthy", "name" => "default", "issuer" => test.issuer, "delivery" => "push",
        "metadataResolved" => true, "pendingAcks" => 0, "jwksUri" => test.jwks_url
      },
      health.to_mapping
    )
    assert_same HealthStatus::DEGRADED, HealthStatus::HEALTHY.worse(HealthStatus::DEGRADED)
    assert_same HealthStatus::UNHEALTHY, HealthStatus::DEGRADED.worse(HealthStatus::UNHEALTHY)
    assert_same HealthStatus::HEALTHY, HealthStatus::HEALTHY.worse(HealthStatus::HEALTHY)
    # without any part, start and stop do nothing
    Transmitter.new.start
    Transmitter.new.stop

    assert_equal DEFAULT_TRANSMITTER_NAME, Transmitter.new.name
    assert_kind_of TransmitterConfig, Transmitter.new.config
  end

  def test_transmitter_starts_and_stops_its_registrar
    test = TestTransmitter.new
    resolver = MetadataResolver.new(test.issuer, nil, test.client)
    stream = ReceiverStream.new
    client = StreamClient.new(resolver, test.client, authorizer: FixedToken.new(EasySsf::Testing::ACCESS_TOKEN))
    registrar = StreamRegistrar.for_managed_stream(
      client, stream, StreamConfiguration.poll(events_requested: ["CaepSessionRevoked"])
    )
    transmitter = Transmitter.new(
      name: "default", issuer: test.issuer, metadata: resolver, stream: stream, registrar: registrar
    )
    transmitter.start
    eventually { registrar.state.equal?(StreamRegistrarState::REGISTERED) }
    health = transmitter.health

    assert_same HealthStatus::HEALTHY, health.status
    assert_equal stream.stream_id, health.stream_id
    assert_equal "registered", health.stream_registration
    assert_nil health.stream_registration_error
    transmitter.stop

    refute_predicate registrar, :running?
  end

  # A registrar or poller that records what the transmitter does with it.
  class Part
    attr_reader :calls, :listeners

    def initialize(name, calls)
      @name = name
      @calls = calls
      @listeners = []
    end

    def add_listener(listener)
      @listeners << listener
    end

    %i[start stop wake_up].each do |action|
      define_method(action) { @calls << "#{@name}.#{action}" }
    end

    def pending_ack_count = 2
    def last_poll_at = Time.utc(2026, 1, 1, 0, 0, 5)
    def last_successful_poll_at = nil
    def last_poll_error = "boom"
    def paused_until = nil
  end

  # not in the Python suite, where the registrar and the poller are the real ones: the registrar
  # starts first and wakes the poller, the poller stops first, and the poller starts only with
  # auto_start_polling
  def test_transmitter_starts_and_stops_its_parts
    calls = []
    registrar = Part.new("registrar", calls)
    poller = Part.new("poller", calls)
    transmitter = Transmitter.new(registrar: registrar, poller: poller, auto_start_polling: true)
    transmitter.start
    registrar.listeners.each { |listener| listener.call(nil) }
    transmitter.stop

    assert_equal %w[registrar.start poller.start poller.wake_up poller.stop registrar.stop], calls
    calls.clear
    Transmitter.new(registrar: registrar, poller: poller).start

    assert_equal %w[registrar.start], calls
    health = Transmitter.new(issuer: "https://transmitter.example", poller: poller).health

    assert_same HealthStatus::UNHEALTHY, health.status
    assert_equal(
      {
        "status" => "unhealthy", "name" => "default", "issuer" => "https://transmitter.example",
        "delivery" => "poll", "metadataResolved" => false, "pendingAcks" => 2, "pollError" => "boom",
        "lastPollAt" => "2026-01-01T00:00:05Z"
      },
      health.to_mapping
    )
  end

  # -- the transmitters of a configured receiver ------------------------------------------------------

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

  # Two transmitters and the receiver configured for them: the first is the default one and
  # expects a header at the push endpoint, the second is named +second+ and expects none.
  def two
    first = TestTransmitter.with_metadata(EasySsf::Testing::MetadataLocation::SSF, host: "first.example")
    second = TestTransmitter.with_metadata(EasySsf::Testing::MetadataLocation::SSF, host: "second.example")
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = first.issuer
    config.expected_audience = EasySsf::Testing::AUDIENCE
    config.push.expected_auth_header = "Bearer first"
    other = EasySsf.default_transmitter_config
    other.transmitter_issuer = second.issuer
    other.expected_audience = EasySsf::Testing::AUDIENCE
    config.transmitters = { "second" => other }
    receiver = Receiver.new(config, http_client: EasySsf::Testing.client_for(first, second),
                                    logger: Logger.new(File::NULL))
    [first, second, receiver]
  end

  def test_verifies_sets_of_every_transmitter_by_issuer
    first, second, receiver = two
    recorder = Recorder.new
    receiver.processor.add_handler(recorder)
    push = receiver.push_handler
    encoded_set = first.set("CaepSessionRevoked", Subjects.iss_sub(first.issuer, "alice"))

    assert_equal 401, push.handle("", encoded_set).status
    assert_equal 202, push.handle("Bearer first", encoded_set).status, "first"
    encoded_set = second.set("CaepSessionRevoked", Subjects.iss_sub(second.issuer, "bob"))

    assert_equal 202, push.handle("", encoded_set).status, "the second expects no header"
    assert_equal 2, recorder.count, "both handled"
    claims = first.set_claims("CaepSessionRevoked", Subjects.iss_sub(first.issuer, "alice"))
    claims["iss"] = "https://unknown.example"
    response = push.handle("", first.sign_set(claims))

    assert_equal 400, response.status
    assert_equal ErrorCode::INVALID_ISSUER, response.body["err"]
  end

  def test_looks_up_transmitters_by_name_and_issuer
    first, second, receiver = two
    by_name = receiver.transmitter("second")

    assert_equal second.issuer, by_name.issuer
    by_issuer = receiver.transmitter_by_issuer(first.issuer)

    assert_equal "default", by_issuer.name
    assert_nil receiver.transmitter("third")
    assert_equal "second", receiver.name_of(second.issuer)
    assert_equal "https://unknown.example", receiver.name_of("https://unknown.example")
    assert_equal "Bearer first", by_issuer.push_authorization_header
    # absent is nil here, "" in Python
    assert_nil receiver.transmitter_by_issuer(second.issuer).push_authorization_header
    assert_empty by_issuer.critical_subject_members, "metadata not resolved yet"
    transmitters = receiver.transmitters

    assert_equal %w[default second], transmitters.map(&:name), "default first"
    assert_equal "default (#{first.issuer})", transmitters[0].to_s
  end

  def test_rejects_duplicate_issuers
    test = TestTransmitter.new
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = test.issuer
    config.expected_audience = EasySsf::Testing::AUDIENCE
    same = EasySsf.default_transmitter_config
    same.transmitter_issuer = test.issuer
    same.expected_audience = EasySsf::Testing::AUDIENCE
    config.transmitters = { "y" => same }
    error = assert_raises(ConfigurationError) { config.validate }

    assert_match(/same issuer/, error.message)
    config.transmitters = { "default" => same }
    error = assert_raises(ConfigurationError) { config.validate }

    assert_match(/transmitters\.default/, error.message)
    # the default transmitter is not needed when others are configured
    config.transmitter_issuer = nil
    config.transmitters = { "okta" => same }
    config.validate
    receiver = Receiver.new(config, http_client: test.client, logger: Logger.new(File::NULL))

    assert_equal ["okta"], receiver.transmitters.map(&:name)
    # a customizer that gives two transmitters the same issuer is refused as well
    config.transmitter_issuer = test.issuer
    other = EasySsf.default_transmitter_config
    other.transmitter_issuer = "https://other.example"
    other.expected_audience = EasySsf::Testing::AUDIENCE
    config.transmitters = { "other" => other }
    same_issuer = ->(transmitter) { transmitter.issuer = test.issuer }
    error = assert_raises(ConfigurationError) do
      Receiver.new(config, http_client: test.client, transmitter_customizers: [same_issuer],
                           logger: Logger.new(File::NULL))
    end

    assert_match(/two transmitters have the issuer/, error.message)
  end

  def test_poller_fetches_as_soon_as_the_stream_is_registered
    test = TestTransmitter.new
    resolver = MetadataResolver.new(test.issuer, nil, test.client)
    tokens = FixedToken.new(EasySsf::Testing::ACCESS_TOKEN)
    client = StreamClient.new(resolver, test.client, authorizer: tokens)
    stream = ReceiverStream.new
    registrar = StreamRegistrar.for_managed_stream(
      client, stream, StreamConfiguration.poll(events_requested: ["CaepSessionRevoked"]),
      logger: Logger.new(File::NULL)
    )
    options = EasySsf.default_poller_options.with(interval: 60, endpoint_retry: 60, logger: Logger.new(File::NULL))
    keys = HttpJwkSetSource.new(test.client, test.jwks_url)
    verifier = JwtVerifier.new(
      test.issuer, keys, EasySsf.default_verifier_options.with(expected_audiences: [EasySsf::Testing::AUDIENCE])
    )
    processor = Processor.new(verifier, dedup_store: InMemoryJtiDedupStore.new(10))
    poller = Poller.new(test.client, tokens, stream.method(:poll_endpoint_url), processor, options: options)
    built = Transmitter.new(
      name: "default", issuer: test.issuer, metadata: resolver, verifier: verifier, stream: stream,
      registrar: registrar, poller: poller, auto_start_polling: true
    )
    built.start
    # the poller looked once without an endpoint and would wait a minute; the registration wakes it
    eventually(what: "a poll right after the registration") { test.poll_requests >= 1 }
    built.stop

    refute_predicate poller, :running?, "stopped"
    refute_predicate registrar, :running?, "stopped"
  end

  # -- the size of a response ---------------------------------------------------------------------------

  # Answers every request with metadata padded to +size+ bytes, with a Content-Length or in
  # chunks without one, and counts the requests.
  class Sized
    attr_reader :requests

    def initialize(size, content_length)
      @size = size
      @content_length = content_length
      @requests = 0
    end

    def call(_request)
      @requests += 1
      prefix = '{"issuer":"https://transmitter.example","pad":"'
      body = "#{prefix}#{"x" * [@size - prefix.bytesize - 2, 0].max}\"}"
      raise "the body has #{body.bytesize} bytes, not #{@size}" unless body.bytesize == @size

      chunks = body.scan(/.{1,65536}/m)
      EasySsf::Testing::Response.new(200, { "Content-Type" => "application/json" }, @content_length ? body : chunks)
    end
  end

  def sized_resolver(transport, max_response_size, client: nil)
    MetadataResolver.new(
      "https://transmitter.example", "https://transmitter.example/metadata",
      client || EasySsf::Testing.client_for(&transport.method(:call)),
      retry_options: EasySsf.default_retry_options.with(initial_backoff: 0.001), max_response_size: max_response_size
    )
  end

  # A client on Faraday's own test adapter, which does not stream the response: the body is
  # checked when it is complete.
  def buffering_client(transport)
    stubs = Faraday::Adapter::Test::Stubs.new
    stubs.get(/.*/) do |env|
      response = transport.call(env)
      body = response.body.is_a?(String) ? response.body : response.body.join
      headers = response.body.is_a?(String) ? { "Content-Length" => body.bytesize.to_s } : {}
      [response.status, response.headers.merge(headers), body]
    end
    Faraday.new { |connection| connection.adapter :test, stubs }
  end

  def test_rejects_response_larger_than_the_maximum
    [true, false].each do |content_length|
      transport = Sized.new(101, content_length)
      error = assert_raises(TransmitterUnavailableError) { sized_resolver(transport, 100).resolve }

      assert_includes error.message, "larger than the 100 bytes accepted"
      assert_equal 1, transport.requests, "not tried again, a larger response comes again"

      # not in the Python suite: the same with an adapter that does not stream
      transport = Sized.new(101, content_length)
      resolver = sized_resolver(transport, 100, client: buffering_client(transport))
      error = assert_raises(TransmitterUnavailableError) { resolver.resolve }

      assert_includes error.message, "larger than the 100 bytes accepted"
      assert_equal 1, transport.requests
    end
  end

  def test_accepts_response_of_the_maximum_size
    [true, false].each do |content_length|
      metadata = sized_resolver(Sized.new(100, content_length), 100).resolve

      assert_equal "https://transmitter.example", metadata.issuer
      transport = Sized.new(100, content_length)

      assert_equal "https://transmitter.example",
                   sized_resolver(transport, 100, client: buffering_client(transport)).resolve.issuer
    end
  end

  def test_bounds_responses_to_four_mib_by_default
    transport = Sized.new(MAX_RESPONSE_SIZE + 1, false)
    error = assert_raises(TransmitterUnavailableError) { sized_resolver(transport, nil).resolve }

    assert_match(/larger than the 4194304 bytes/, error.message)
  end

  def test_response_too_large_error_names_the_url_and_the_maximum
    error = ResponseTooLargeError.new("https://transmitter.example/metadata", 100)

    assert_equal "The response of https://transmitter.example/metadata is larger than the 100 bytes accepted",
                 error.message
    assert_equal "https://transmitter.example/metadata", error.url
    assert_equal 100, error.max_size
  end

  # not in the Python suite, where the body of a redirect is never read: it is dropped, whatever
  # its size, and the answer that follows is bounded
  def test_body_of_a_redirect_does_not_count
    client = EasySsf::Testing.client_for do |request|
      next EasySsf::Testing::Response.new(302, { "Location" => "/b" }, ["x" * 500]) if request.path == "/a"

      EasySsf::Testing::Response.new(200, {}, "ok")
    end
    response = EasySsf.send_request(client, "GET", "https://transmitter.example/a", max_response_size: 100)

    assert_equal "ok", response.body
  end
end
