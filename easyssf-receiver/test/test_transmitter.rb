# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "tmpdir"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# SsfTransmittersTests and SsfTransmitterTests of the Java library, +receiver/transmitter_test.go+
# of the Go port, +tests/test_transmitter.py+ of the Python port: the URI policy, the metadata
# locations, redirects, the client credentials token provider, and the transmitters of a
# configured receiver.
#
# Changed, because it tests what only Python has:
# test_sync_callable_provides_the_client_assertion_from_a_worker_thread is
# test_callable_provides_the_client_assertion_on_the_thread_that_asks_for_the_token (there is no
# event loop to keep free). Keys are OpenSSL::PKey objects where Python has joserfc and
# cryptography keys, and there is no Ed25519 key to refuse as a signing key of the SETs, only as
# the key of a client assertion.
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
    # an endpoint the transmitter provides may hold a token: the message does not name it
    assert_equal "The JWK Set URL must use https", error.message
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
      client, stream, StreamRequest.poll(events_requested: ["CaepSessionRevoked"])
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
      client, stream, StreamRequest.poll(events_requested: ["CaepSessionRevoked"]),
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

    # a URL of the transmitter may hold a token: at the error, not in its message
    assert_equal "The response of the transmitter is larger than the 100 bytes accepted", error.message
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

  # -- client authentication without a secret ----------------------------------------------------------
  # ClientCredentialsSsfTransmitterTokenProviderTests and ClientAuthenticationEndToEndTests

  T = EasySsf::Testing
  CLIENT_ID = T::CLIENT_ID
  CLIENT_SECRET = T::CLIENT_SECRET
  ACCESS_TOKEN = T::ACCESS_TOKEN
  CLUSTER = "https://kubernetes.example"
  ACCOUNT = "system:serviceaccount:apps:receiver"

  # Records the form and the +Authorization+ header of every token request on its way to the
  # transmitter.
  class TokenRequests
    attr_reader :forms, :basics, :client

    def initialize(test)
      @forms = []
      @basics = []
      @client = EasySsf::Testing.client_for(test) do |request|
        if request.url.to_s == test.token_url
          @forms << URI.decode_www_form(request.body).to_h
          @basics << request.headers["Authorization"]
        end
        nil
      end
    end

    def last
      @forms.last
    end
  end

  # The header and the claims of the client assertion of a token request.
  def assertion_of(form)
    assert_equal "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"]
    assertion = form["client_assertion"]
    [JSON.parse(assertion.split(".").first.tr("-_", "+/").unpack1("m")), T.claims_of(assertion)]
  end

  # The key as PEM: PKCS #8, encrypted with the password if there is one, or the traditional
  # format of the key type (PKCS #1, SEC 1).
  def pem_of(key, password: nil, traditional: false)
    return key.to_pem if traditional
    return key.private_to_pem if password.nil?

    key.private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), password)
  end

  def ec_key(curve = "secp384r1")
    OpenSSL::PKey::EC.generate(curve)
  end

  def in_an_hour
    Time.now.utc + 3600
  end

  def unavailable(provider)
    assert_raises(TransmitterUnavailableError) { provider.access_token }
  end

  def test_basic_credentials_are_form_encoded_before_they_are_joined
    test = TestTransmitter.new
    requests = TokenRequests.new(test)
    provider = ClientCredentialsTokenProvider.new(requests.client, test.token_url, "app/1:x", "s+c%r t")
    unavailable(provider)
    # RFC 6749, section 2.3.1
    assert_equal "Basic #{["app%2F1%3Ax:s%2Bc%25r+t"].pack("m0")}", requests.basics[0]
  end

  def test_client_authenticating_with_its_certificate_sends_its_id_and_no_secret
    test = TestTransmitter.new
    requests = TokenRequests.new(test)
    provider = ClientCredentialsTokenProvider.with_tls_client_authentication(requests.client, test.token_url, CLIENT_ID)
    # the in-process client has no handshake and so no certificate: refused, but asked properly
    unavailable(provider)
    form = requests.last

    assert_equal [CLIENT_ID, "client_credentials"], form.values_at("client_id", "grant_type")
    refute form.key?("client_secret")
    refute form.key?("client_assertion")
    assert_nil requests.basics[0]
  end

  def test_private_key_jwt_needs_a_key_and_an_algorithm_that_fits_it
    test = TestTransmitter.new
    new_provider = lambda do |key, algorithm = nil|
      options = EasySsf.default_client_credentials_options.with(client_assertion_algorithm: algorithm)
      ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, CLIENT_ID, key, options: options)
    end
    rsa_key = T.shared_key.key
    p384 = ec_key

    [nil, OpenSSL::PKey.generate_key("ED25519"), "secret", rsa_key.public_key,
     OpenSSL::PKey::EC.generate("secp256k1")].each do |key|
      assert_match(/RSA key or an EC key/, assert_raises(ArgumentError) { new_provider.call(key) }.message)
    end
    [[rsa_key, "ES256"], [p384, "RS256"], [p384, "ES256"], [rsa_key, "HS256"]].each do |key, algorithm|
      failed = assert_raises(ArgumentError, algorithm) { new_provider.call(key, algorithm) }

      assert_match(/does not fit the key/, failed.message)
    end
    [nil, "", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"].each do |algorithm|
      new_provider.call(rsa_key, algorithm)
    end
    new_provider.call(p384, "ES384")
    failed = assert_raises(ArgumentError) do
      ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, " ", rsa_key)
    end

    assert_match(/client id/, failed.message)
  end

  def test_private_key_jwt_sends_a_new_signed_assertion_with_every_token_request
    test = TestTransmitter.new
    key = T.shared_key.with_key_id("receiver-key")
    test.require_private_key_jwt(key)
    requests = TokenRequests.new(test)
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
      requests.client, test.token_url, CLIENT_ID, key.key, key_id: "receiver-key"
    )

    assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
    header, claims = assertion_of(requests.last)

    assert_equal({ "alg" => "RS256", "typ" => "JWT", "kid" => "receiver-key" }, header)
    assert_equal [CLIENT_ID, CLIENT_ID, test.token_url], claims.values_at("iss", "sub", "aud")
    refute_nil claims["jti"]
    assert_equal 60, claims["exp"] - claims["iat"]
    assert_equal claims["iat"], claims["nbf"], "not valid before it was issued"
    assert_equal CLIENT_ID, requests.last["client_id"]
    refute requests.last.key?("client_secret")
    assert_nil requests.basics[0]
    # the transmitter takes an assertion once: the next token request carries a new one
    provider.invalidate
    provider.access_token

    refute_equal claims["jti"], assertion_of(requests.last)[1]["jti"], "a new jti"
    assert_empty test.client_authentication_failures
    refute_includes provider.inspect, "PRIVATE"
    assert_includes provider.inspect, "private_key_jwt"
  end

  def test_private_key_jwt_algorithm_follows_the_key_and_audience_and_algorithm_are_configurable
    test = TestTransmitter.new
    [%w[prime256v1 ES256], %w[secp384r1 ES384], %w[secp521r1 ES512]].each do |curve, algorithm|
      key = ec_key(curve)
      test.require_private_key_jwt(key)
      requests = TokenRequests.new(test)
      log = StringIO.new
      options = EasySsf.default_client_credentials_options.with(logger: Logger.new(log))
      provider = ClientCredentialsTokenProvider.with_private_key_jwt(
        requests.client, test.token_url, CLIENT_ID, key, options: options
      )

      assert_equal ACCESS_TOKEN, provider.access_token, [algorithm, test.client_authentication_failures].inspect
      header, = assertion_of(requests.last)

      assert_equal algorithm, header["alg"]
      refute header.key?("kid")
      # ES256 is being deprecated: used with a warning
      assert_equal algorithm == "ES256", log.string.include?("256-bit elliptic curves"), algorithm
    end
    key = T.shared_key
    test.require_private_key_jwt(key)
    requests = TokenRequests.new(test)
    # an authorization server that expects its issuer as the audience
    options = EasySsf.default_client_credentials_options.with(
      client_assertion_algorithm: "PS384", client_assertion_audience: test.issuer
    )
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
      requests.client, test.token_url, CLIENT_ID, key.key, options: options
    )

    assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
    header, claims = assertion_of(requests.last)

    assert_equal ["PS384", test.issuer], [header["alg"], claims["aud"]]
  end

  def test_assertion_signed_with_another_key_than_the_one_of_the_client_is_refused
    test = TestTransmitter.new
    test.require_private_key_jwt(ec_key)
    unavailable(ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, CLIENT_ID, ec_key))
    # nor is a client with a secret taken where an assertion is required
    unavailable(ClientCredentialsTokenProvider.new(test.client, test.token_url, CLIENT_ID, CLIENT_SECRET))
    failures = test.client_authentication_failures

    assert_equal 2, failures.size, failures.inspect
    assert_includes failures[0], "not signed with a key of the client"
    assert_includes failures[1], "client_assertion"
    # an assertion for another audience
    key = ec_key
    test.require_private_key_jwt(key)
    options = EasySsf.default_client_credentials_options.with(
      client_assertion_audience: "https://another-server.example"
    )
    unavailable(
      ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, CLIENT_ID, key, options: options)
    )

    assert_includes test.client_authentication_failures.last, "aud"
  end

  def test_fails_without_client_assertion_and_asks_for_it_again
    test = TestTransmitter.new
    platform = T.generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    asked = 0
    assertion = nil
    assertions = lambda do
      asked += 1
      raise "the platform has not issued the token yet" if assertion.nil?

      assertion
    end
    requests = TokenRequests.new(test)
    provider = ClientCredentialsTokenProvider.with_client_assertion(requests.client, test.token_url, nil, assertions)

    assert_match(/could not obtain the client assertion/, unavailable(provider).message)
    assert_equal 0, test.requests, "fails like an unavailable token endpoint, without a request"
    assertion = "  "

    assert_match(/there is no client assertion/, unavailable(provider).message)
    assert_equal 0, test.requests
    assertion = issued = test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour)

    assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
    assert_equal 3, asked
    # the assertion alone tells the client: no client_id
    refute requests.last.key?("client_id")
    assert_equal issued, requests.last["client_assertion"]
    # the token of a platform is presented until the platform replaces it
    provider.invalidate

    assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
    assert_raises(ArgumentError) do
      ClientCredentialsTokenProvider.with_client_assertion(test.client, test.token_url, nil, 42)
    end
  end

  def test_client_assertion_is_read_from_the_file_for_every_token_request
    Dir.mktmpdir do |directory|
      test = TestTransmitter.new
      platform = T.generate_key(2048, "cluster")
      test.require_client_assertion(CLUSTER, ACCOUNT, platform)
      file = File.join(directory, "token")
      requests = TokenRequests.new(test)
      assertions = FileClientAssertionProvider.new(file)
      provider = ClientCredentialsTokenProvider.with_client_assertion(
        requests.client, test.token_url, CLIENT_ID, assertions
      )
      # the file need not exist yet
      unavailable(provider)
      # an expired token, an empty file, the token of another workload, of another platform
      other = T.generate_key(2048, "other-cluster")
      [
        test.sign_client_assertion(platform, CLUSTER, ACCOUNT, Time.now.utc - 60), "\n",
        test.sign_client_assertion(platform, CLUSTER, "system:serviceaccount:apps:other", in_an_hour),
        test.sign_client_assertion(other, CLUSTER, ACCOUNT, in_an_hour)
      ].each do |content|
        File.write(file, content)
        unavailable(provider)
      end
      # the platform replaces the token
      replaced = test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour)
      File.write(file, "#{replaced}\n")

      assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
      assert_equal [replaced, CLIENT_ID], requests.last.values_at("client_assertion", "client_id")
      # the file, never its content
      assert_includes assertions.inspect, file
      refute_includes assertions.inspect, replaced
      assert_equal file, assertions.path
    end
  end

  # A transmitter that serves over TLS and requires the certificate of the receiver; the block is
  # given the transmitter, the TlsServer and the identity of the receiver.
  def mutual_tls
    test = TestTransmitter.new
    identity = T.new_tls_identity("receiver")
    test.require_client_certificate(identity)
    test.start_tls(T.new_tls_identity("transmitter", test.host), identity) { |server| yield test, server, identity }
  end

  def test_client_without_certificate_gets_no_token
    mutual_tls do |test, server, _|
      unavailable(
        ClientCredentialsTokenProvider.with_tls_client_authentication(server.client(nil), test.token_url, CLIENT_ID)
      )

      assert_equal ["The client presented no certificate"], test.client_authentication_failures
    end
  end

  def test_client_with_a_certificate_the_transmitter_does_not_trust_gets_no_token
    mutual_tls do |test, server, _|
      stranger = T.new_tls_identity("stranger")
      # the handshake fails
      unavailable(
        ClientCredentialsTokenProvider.with_tls_client_authentication(server.client(stranger), test.token_url,
                                                                      CLIENT_ID)
      )

      assert_equal 0, test.token_requests
    end
  end

  def test_access_token_is_of_no_use_to_a_client_without_the_certificate_it_is_bound_to
    mutual_tls do |test, server, identity|
      tokens = ClientCredentialsTokenProvider.with_tls_client_authentication(
        server.client(identity), test.token_url, CLIENT_ID
      )
      token = tokens.access_token
      # RFC 8705, section 3: with the token, but without the certificate
      without = server.client(nil)
      resolver = MetadataResolver.new(test.issuer, nil, without)
      refused = assert_raises(StreamError) do
        StreamClient.new(resolver, without, authorizer: FixedToken.new(token)).streams
      end

      assert_equal 401, refused.status
      assert_empty StreamClient.new(resolver, server.client(identity), authorizer: FixedToken.new(token)).streams
    end
  end

  # The configuration of a receiver that registers its stream and polls.
  def receiver_that_polls(test)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = test.issuer
    config.delivery_method = "poll"
    config.oauth2.token_uri = test.token_url
    config.oauth2.client_id = CLIENT_ID
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.poll.interval = 0.05
    config
  end

  def quiet_receiver(config, **)
    Receiver.new(config, logger: Logger.new(File::NULL), **)
  end

  # Runs a receiver from the token request to an acknowledged SET.
  def registers_its_stream_and_polls(test, config, **)
    recorder = Recorder.new
    quiet_receiver(config, handlers: [recorder], **).run do
      eventually(what: "the stream") { !test.streams.empty? }
      claims = test.set_claims("CaepSessionRevoked", Subjects.iss_sub(test.issuer, "alice"))
      claims["aud"] = Claims.audiences(test.streams[0]["aud"])[0]
      test.queue_set(test.sign_set(claims))
      eventually(what: "the acknowledged SET") { recorder.count == 1 && test.acknowledged_sets.size == 1 }
    end

    assert_empty test.client_authentication_failures
  end

  def test_receiver_with_a_certificate_registers_its_stream_and_polls
    mutual_tls do |test, server, identity|
      config = receiver_that_polls(test)
      config.oauth2.client_authentication_method = "tls-client-auth"
      # the HTTP client presents the certificate, to the token endpoint and to the transmitter
      registers_its_stream_and_polls(test, config, http_client: server.client(identity))
    end
  end

  def test_receiver_with_an_rsa_key_registers_its_stream_and_polls
    test = TestTransmitter.new
    key = T.shared_key.with_key_id("receiver-key")
    test.require_private_key_jwt(key)
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "private-key-jwt"
    # the PEM content itself, PKCS #1
    config.oauth2.private_key_jwt.private_key = pem_of(key.key, traditional: true)
    config.oauth2.private_key_jwt.key_id = "receiver-key"
    config.oauth2.private_key_jwt.algorithm = "PS256"
    registers_its_stream_and_polls(test, config, http_client: test.client)
  end

  def test_receiver_with_an_ec_key_registers_its_stream_and_polls
    Dir.mktmpdir do |directory|
      test = TestTransmitter.new
      key = ec_key
      test.require_private_key_jwt(key)
      # the location of the key
      file = File.join(directory, "receiver.key")
      File.write(file, pem_of(key))
      config = receiver_that_polls(test)
      config.oauth2.client_authentication_method = "private_key_jwt"
      config.oauth2.private_key_jwt.private_key = "file:#{file}"
      registers_its_stream_and_polls(test, config, http_client: test.client)
    end
  end

  def test_receiver_with_an_encrypted_key_and_its_password_registers_its_stream_and_polls
    Dir.mktmpdir do |directory|
      test = TestTransmitter.new
      key = ec_key
      test.require_private_key_jwt(key)
      file = File.join(directory, "receiver.key")
      File.write(file, pem_of(key, password: "s3same"))
      config = receiver_that_polls(test)
      config.oauth2.client_authentication_method = "private-key-jwt"
      config.oauth2.private_key_jwt.private_key = file
      # without the password, and with a wrong one: the start fails, and shows neither
      [nil, "", "wr0ng"].each do |password|
        config.oauth2.private_key_jwt.private_key_password = password
        failed = assert_raises(ConfigurationError) { quiet_receiver(config, http_client: test.client) }

        assert_match(/oauth2\.private-key-jwt\.private-key/, failed.message)
        refute_includes failed.message, "wr0ng"
        refute_includes failed.message, "BEGIN"
      end
      config.oauth2.private_key_jwt.private_key_password = "s3same"

      refute_includes config.inspect, "s3same"
      registers_its_stream_and_polls(test, config, http_client: test.client)
    end
  end

  def test_receiver_with_an_assertion_of_the_platform_registers_its_stream_and_polls
    Dir.mktmpdir do |directory|
      test = TestTransmitter.new
      platform = T.generate_key(2048, "cluster")
      test.require_client_assertion(CLUSTER, ACCOUNT, platform)
      file = File.join(directory, "token")
      File.write(file, test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour))
      config = receiver_that_polls(test)
      config.oauth2.client_authentication_method = "client-assertion"
      config.oauth2.client_assertion.file = file
      registers_its_stream_and_polls(test, config, http_client: test.client)
      # or from a provider of the application, without a client id
      test.reset
      config.oauth2.client_assertion.file = nil
      config.oauth2.client_id = nil
      failed = assert_raises(ConfigurationError) { quiet_receiver(config, http_client: test.client) }

      assert_match(/oauth2\.client-assertion\.file/, failed.message)
      provider = -> { test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour) }
      registers_its_stream_and_polls(test, config, http_client: test.client, client_assertion_provider: provider)
    end
  end

  def test_callable_provides_the_client_assertion_on_the_thread_that_asks_for_the_token
    test = TestTransmitter.new
    platform = T.generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    threads = Queue.new
    provider = lambda do
      threads << Thread.current.name
      test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour)
    end
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "client_assertion"
    registers_its_stream_and_polls(test, config, http_client: test.client, client_assertion_provider: provider)

    refute_predicate threads, :empty?
    # a thread of the receiver, not the one of the test
    refute_equal Thread.current.name, threads.pop
  end

  def test_private_key_that_cannot_be_read_fails_the_start_without_showing_it
    Dir.mktmpdir do |directory|
      test = TestTransmitter.new
      config = receiver_that_polls(test)
      config.oauth2.client_authentication_method = "private-key-jwt"

      assert_match(/oauth2\.private-key-jwt\.private-key/, assert_raises(ConfigurationError) do
        config.validate
      end.message)
      [
        "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nc2VjcmV0\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "-----BEGIN CERTIFICATE-----\nc2VjcmV0\n-----END CERTIFICATE-----\n",
        OpenSSL::PKey.generate_key("ED25519").private_to_pem,
        File.join(directory, "missing.key")
      ].each do |key|
        config.oauth2.private_key_jwt.private_key = key
        failed = assert_raises(ConfigurationError) { quiet_receiver(config, http_client: test.client) }

        assert_match(/oauth2\.private-key-jwt\.private-key/, failed.message)
        refute_includes failed.message, "c2VjcmV0"
        refute_includes failed.message, "BEGIN"
      end
      # a key that does not fit the configured algorithm
      config.oauth2.private_key_jwt.private_key = pem_of(ec_key)
      config.oauth2.private_key_jwt.algorithm = "RS256"
      failed = assert_raises(ConfigurationError) { quiet_receiver(config, http_client: test.client) }

      assert_match(/oauth2\.private-key-jwt: the algorithm RS256 does not fit/, failed.message)
      config.oauth2.private_key_jwt.algorithm = "HS256"

      assert_match(/oauth2\.private-key-jwt\.algorithm/, assert_raises(ConfigurationError) { config.validate }.message)
      refute_includes config.inspect, "PRIVATE KEY"
    end
  end

  def test_private_key_is_read_from_a_pem_document_with_a_certificate_before_it
    identity = T.new_tls_identity("receiver")
    key = EasySsf.parse_private_key_pem(identity.certificate_pem + identity.key_pem)

    assert_kind_of OpenSSL::PKey::EC, key
    assert_predicate key, :private?
    assert_equal "prime256v1", key.group.curve_name
    rsa_key = T.shared_key.key
    [false, true].each do |traditional|
      read = EasySsf.load_private_key(pem_of(rsa_key, traditional: traditional))

      assert_kind_of OpenSSL::PKey::RSA, read
      assert_equal rsa_key.public_to_der, read.public_to_der
    end
    encrypted = pem_of(rsa_key, password: "s3same")

    assert_kind_of OpenSSL::PKey::RSA, EasySsf.parse_private_key_pem(encrypted, password: "s3same")
    [nil, "", "wr0ng"].each do |password|
      failed = assert_raises(ArgumentError) { EasySsf.parse_private_key_pem(encrypted, password: password) }

      refute_includes failed.message, "BEGIN"
    end
    failed = assert_raises(ArgumentError) { EasySsf.parse_private_key_pem(identity.certificate_pem) }

    assert_match(/no private key/, failed.message)
  end

  # -- SsfTransmittersTests: the issuers a transmitter is responsible for ------------------------------

  def test_transmitter_is_responsible_for_its_own_issuer_unless_given_others
    idp = "https://idp.example"
    first = TestTransmitter.with_metadata(T::MetadataLocation::SSF, host: "first.example")
    second = TestTransmitter.with_metadata(T::MetadataLocation::SSF, host: "second.example")
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = first.issuer
    config.expected_audience = T::AUDIENCE
    other = EasySsf.default_transmitter_config
    other.transmitter_issuer = second.issuer
    other.expected_audience = T::AUDIENCE
    # an SSF service next to the identity provider that issues the tokens
    other.subject_issuers = [idp, " "]
    config.transmitters = { "second" => other }
    told = {}
    handler = ->(event) { told[event.event_token.issuer] = event.subject_issuers }
    receiver = quiet_receiver(config, http_client: T.client_for(first, second), handlers: [handler])

    assert_empty receiver.transmitter("default").subject_issuers
    assert_equal [idp], receiver.transmitter("second").subject_issuers
    # both transmitters name alice of the identity provider; only the second speaks for it
    [first, second].each do |transmitter|
      encoded_set = transmitter.set("CaepSessionRevoked", Subjects.iss_sub(idp, "alice-of-#{transmitter.host}"))

      assert_predicate receiver.push_handler.handle(nil, encoded_set), :accepted?
    end
    assert_equal({ first.issuer => [first.issuer], second.issuer => [second.issuer, idp] }, told)
    store = receiver.token_revocation_store

    refute EasySsf.revoked?(store, TokenClaims.new(issuer: idp, subject: "alice-of-first.example")),
           "the tenant of the first transmitter revoked the tokens of a user of another issuer"
    assert EasySsf.revoked?(store, TokenClaims.new(issuer: idp, subject: "alice-of-second.example"))
  end

  # private_key_jwt for a server that finds the key by its certificate (Microsoft Entra ID)

  def refused_with(text, &)
    assert_includes assert_raises(ArgumentError, &).message, text
  end

  def test_certificate_of_the_client_assertion_has_to_be_the_one_of_the_key
    test = TestTransmitter.new
    receiver = T.new_tls_identity("receiver")
    other = T.new_tls_identity("other")
    refused = assert_raises(ArgumentError) do
      ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, CLIENT_ID, receiver.key,
                                                          certificate: other.certificate)
    end

    assert_match(/CN=other.*not the one of the private key/, refused.message)
    # a certificate for a key of another type
    refused_with("not the one of the private key") do
      ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, CLIENT_ID, T.shared_key.key,
                                                          certificate: receiver.certificate)
    end
  end

  def test_assertion_that_does_not_name_the_certificate_of_the_client_is_refused
    test = TestTransmitter.new
    receiver = T.new_tls_identity("receiver")
    stranger = T.new_tls_identity("stranger")
    test.require_private_key_jwt(receiver.certificate)
    quiet = EasySsf.default_client_credentials_options.with(logger: Logger.new(File::NULL))
    # signed with the right key, but only a kid tells which
    unavailable(ClientCredentialsTokenProvider.with_private_key_jwt(
                  test.client, test.token_url, CLIENT_ID, receiver.key, key_id: "receiver", options: quiet
                ))
    # a certificate the client has not registered, with its key
    unavailable(ClientCredentialsTokenProvider.with_private_key_jwt(
                  test.client, test.token_url, CLIENT_ID, stranger.key, certificate: stranger.certificate,
                                                                        options: quiet
                ))

    assert_equal ["The client assertion does not name a certificate of the client in its x5t#S256 header"] * 2,
                 test.client_authentication_failures
  end

  def test_private_key_jwt_names_the_certificate_of_its_key_by_its_thumbprint
    test = TestTransmitter.new
    receiver = T.new_tls_identity("receiver")
    stranger = T.new_tls_identity("stranger")
    test.require_private_key_jwt(stranger, receiver)
    requests = TokenRequests.new(test)
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
      requests.client, test.token_url, CLIENT_ID, receiver.key,
      key_id: "key-1", certificate: receiver.certificate,
      options: EasySsf.default_client_credentials_options.with(logger: Logger.new(File::NULL))
    )

    assert_equal ACCESS_TOKEN, provider.access_token, test.client_authentication_failures.inspect
    header, claims = assertion_of(requests.last)
    # RFC 7515, section 4.1.8: the SHA-256 digest of the DER encoding, base64url
    thumbprint = [OpenSSL::Digest::SHA256.digest(receiver.certificate_der)].pack("m0").tr("+/", "-_").delete("=")

    assert_equal({ "alg" => "ES256", "typ" => "JWT", "kid" => "key-1", "x5t#S256" => thumbprint }, header)
    # RFC 7523, section 3: optional, and listed by Microsoft Entra ID
    assert_equal claims["iat"], claims["nbf"]
    assert_empty test.client_authentication_failures
  end

  def certificate_config(test, receiver, certificate_setting)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = test.issuer
    config.expected_audience = T::AUDIENCE
    config.delivery_method = "poll"
    config.poll.endpoint_url = test.poll_url
    config.oauth2.token_uri = test.token_url
    config.oauth2.client_id = CLIENT_ID
    config.oauth2.client_authentication_method = "private-key-jwt"
    config.oauth2.private_key_jwt.private_key = receiver.key_pem
    config.oauth2.private_key_jwt.certificate = certificate_setting
    config
  end

  def test_receiver_reads_the_certificate_of_its_client_assertion_from_the_configuration
    test = TestTransmitter.new
    receiver = T.new_tls_identity("receiver")
    test.require_private_key_jwt(receiver.certificate)
    quiet = Logger.new(File::NULL)
    Dir.mktmpdir do |directory|
      certificate = File.join(directory, "receiver.crt")
      File.write(certificate, receiver.certificate_pem)
      ["file:#{certificate}", certificate, receiver.certificate_pem].each do |setting|
        built = Receiver.new(certificate_config(test, receiver, setting), http_client: test.client, logger: quiet)

        assert_equal ACCESS_TOKEN, built.transmitters[0].tokens.access_token,
                     test.client_authentication_failures.inspect
      end
      missing = assert_raises(ConfigurationError) do
        Receiver.new(certificate_config(test, receiver, File.join(directory, "missing.crt")),
                     http_client: test.client, logger: quiet)
      end

      assert_includes missing.message, "oauth2.private-key-jwt.certificate: The certificate could not be"
      not_the_one = assert_raises(ConfigurationError) do
        Receiver.new(certificate_config(test, receiver, T.new_tls_identity("other").certificate_pem),
                     http_client: test.client, logger: quiet)
      end

      assert_includes not_the_one.message, "not the one of the private key"
    end
  end

  def test_url_the_policy_refuses_is_named_without_its_query
    policy = UriPolicy.new

    [
      -> { policy.check_endpoint("http://idp.example/poll?token=s3cr3t", "the poll endpoint") },
      -> { policy.check_endpoint("https://idp.example/poll?token=s3cr3t#fragment", "the poll endpoint") },
      -> { policy.check_endpoint("https://user:s3cr3t@/poll", "the poll endpoint") },
      -> { policy.check_endpoint("https://user:s3cr3t@idp.example/poll", "the poll endpoint") },
      -> { policy.check_issuer("https://idp.example?token=s3cr3t") },
      -> { policy.check_issuer("https://user:s3cr3t@idp.example") },
      -> { policy.check_redirect("https://evil.example/poll?token=s3cr3t", "https://idp.example/poll?token=s3cr3t") }
    ].each do |refused|
      refute_includes assert_raises(UriPolicyError, &refused).message, "s3cr3t"
    end
  end

  def test_failed_token_request_names_the_token_endpoint_without_its_query
    transmitter = TestTransmitter.new
    transmitter.set_available(false)
    provider = ClientCredentialsTokenProvider.new(transmitter.client, "#{transmitter.token_url}?tenant=s3cr3t",
                                                  CLIENT_ID, CLIENT_SECRET)
    failed = unavailable(provider)

    refute_includes failed.message, "s3cr3t"
    assert_includes failed.message, "#{transmitter.token_url} (the rest of the URL is left out)"
  end

  def test_error_of_the_http_client_is_quoted_without_the_secrets_of_the_url_it_names
    cause = IOError.new("GET https://idp.example/.well-known/ssf-configuration?key=s3cr3t failed")

    refute_includes TransmitterUnavailableError.new("could not resolve the metadata", cause: cause).message, "s3cr3t"
  end
end
