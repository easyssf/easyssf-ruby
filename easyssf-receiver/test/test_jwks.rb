# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# The JWK Set sources: the JWKS parts of +receiver/set_test.go+ and +authorizer_test.go+ of the Go
# port, +tests/test_jwks.py+ of the Python port.
class JwksTest < Minitest::Test
  include EasySsf

  TestTransmitter = EasySsf::Testing::TestTransmitter
  JWKS_PATH = "/realms/test/protocol/openid-connect/certs"

  def kids(keys)
    keys.keys.map(&:kid)
  end

  # what must fail

  def test_unreachable_jwk_set_is_reported_as_unavailable_and_not_cached
    transmitter = TestTransmitter.new
    transmitter.remove_document(JWKS_PATH)
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    assert_raises(TransmitterUnavailableError) { source.jwk_set }
    transmitter.publish_jwks(transmitter.key)

    assert_equal ["test-key"], kids(source.jwk_set)
  end

  def test_unroutable_host_is_reported_as_unavailable
    transmitter = TestTransmitter.new
    source = HttpJwkSetSource.new(transmitter.client, "https://elsewhere.example/certs")
    unavailable = assert_raises(TransmitterUnavailableError) { source.jwk_set }

    assert_kind_of Faraday::ConnectionFailed, unavailable.cause
  end

  def test_document_that_is_not_a_jwk_set_is_reported_as_unavailable
    transmitter = TestTransmitter.new
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    [
      "not json",
      "[]",
      '{"nokeys": 1}',
      '{"keys": "x"}',
      '{"keys": [1]}',
      '{"keys": [{"kty": "RSA", "n": "x"}]}',
      # not in the Python suite: a key without a type, and keys that are no keys
      '{"keys": [{"kid": "untyped"}]}',
      '{"keys": [{"kty": "RSA", "n": "!", "e": "AQAB"}]}',
      '{"keys": [{"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"}]}'
    ].each do |body|
      transmitter.publish_document(JWKS_PATH, body)
      assert_raises(TransmitterUnavailableError, body) { source.jwk_set }
    end
  end

  def test_resolver_failure_is_raised_and_tried_again_on_the_next_use
    transmitter = TestTransmitter.new
    attempts = 0
    resolve = lambda do
      attempts += 1
      raise TransmitterUnavailableError, "no metadata yet" if attempts == 1

      transmitter.jwks_url
    end
    source = HttpJwkSetSource.new(transmitter.client, resolve)
    assert_raises(TransmitterUnavailableError) { source.jwk_set }

    assert_nil source.url
    assert_equal ["test-key"], kids(source.jwk_set)
    assert_equal transmitter.jwks_url, source.url
    assert_equal 2, attempts
  end

  def test_failing_fetch_is_reported_as_unavailable
    transmitter = TestTransmitter.new
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url, fetch: ->(_url) { raise "boom" })
    unavailable = assert_raises(TransmitterUnavailableError) { source.jwk_set }

    assert_kind_of RuntimeError, unavailable.cause
  end

  # what works

  def test_parses_jwk_set_skipping_unknown_key_types_and_accepting_an_empty_set
    rsa = EasySsf::Testing.generate_key(2048, "rsa").public_jwk
    keys = EasySsf.parse_jwk_set(JSON.generate({ "keys" => [rsa, { "kty" => "PQ", "kid" => "future" }] }))

    assert_equal ["rsa"], kids(keys)
    assert_empty kids(EasySsf.parse_jwk_set({ "keys" => [] }))
    assert_equal ["rsa"], kids(EasySsf.parse_jwk_set(JSON.generate({ "keys" => [rsa] }).b))
  end

  # not in the Python suite, whose keys are the ones of joserfc: what a Jwk and a JwkSet give the
  # verifier, the key types this port does not support, and private members that are not kept
  def test_jwk_set_holds_the_public_keys_the_verifier_selects_from
    rsa = EasySsf::Testing.shared_key
    ec = EasySsf::Testing::SigningKey.new("ec", OpenSSL::PKey::EC.generate("prime256v1"))
    private_jwk = JWT::JWK.new(rsa.key).export(include_private: true).transform_keys(&:to_s)
    keys = EasySsf.parse_jwk_set(
      {
        "keys" => [
          private_jwk.merge("kid" => "rsa", "alg" => "RS256", "use" => "sig"),
          ec.public_jwk,
          # Ed25519, a symmetric key and a curve without an algorithm here: skipped, not malformed
          { "kty" => "OKP", "crv" => "Ed25519", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid" => "ed" },
          { "kty" => "oct", "k" => "c2VjcmV0", "kid" => "hmac" },
          { "kty" => "EC", "crv" => "secp256k1", "x" => "AAAA", "y" => "AAAA", "kid" => "k1" }
        ]
      }
    )

    assert_equal %w[rsa ec], keys.kids
    assert_equal 2, keys.size
    refute_empty keys
    key = keys["rsa"]

    assert_equal %w[RSA RS256 sig], [key.kty, key.alg, key.use]
    assert_equal 2048, key.rsa_key_bits
    assert_kind_of OpenSSL::PKey::RSA, key.verify_key
    refute_predicate key.verify_key, :private?
    assert_equal rsa.key.n, key.verify_key.n
    refute key.claims.key?("d"), "the private members are not kept"
    assert_predicate key.claims, :frozen?
    assert_predicate key, :frozen?
    assert_equal private_jwk["n"], key["n"]
    refute_includes key.inspect, private_jwk["n"]
    ec_key = keys["ec"]

    assert_equal ["EC", "P-256", nil, "sig"], [ec_key.kty, ec_key.crv, ec_key.alg, ec_key.use]
    assert_equal 0, ec_key.rsa_key_bits
    assert_kind_of OpenSSL::PKey::EC, ec_key.verify_key
    refute_predicate ec_key.verify_key, :private?
    assert_nil keys["ed"]
    assert_equal keys, EasySsf.parse_jwk_set(JSON.generate(keys.to_h))
    assert_same keys, EasySsf.parse_jwk_set(keys)
    assert_equal keys.to_a, JwkSet.new(keys.map(&:claims)).keys
    assert Jwk.supported?(ec.public_jwk)
    refute Jwk.supported?({ "kty" => "OKP", "crv" => "Ed25519" })
    assert_raises(ArgumentError) { Jwk.new({ "kty" => "OKP", "crv" => "Ed25519", "x" => "AAAA" }) }
    assert_raises(ArgumentError) { Jwk.new({ "kty" => "RSA", "n" => 1, "e" => "AQAB" }) }

    # the key verifies what the transmitter signed
    signed = EasySsf::Testing.sign_with(ec, "ES256", nil, { "jti" => "1" })
    token = JWT::EncodedToken.new(signed)
    token.verify_signature!(algorithm: "ES256", key: ec_key.verify_key)
    assert_raises(JWT::VerificationError) { token.verify_signature!(algorithm: "RS256", key: key.verify_key) }
  end

  def test_static_jwk_set_serves_the_keys_given
    key = EasySsf::Testing.generate_key(2048, "static")
    source = StaticJwkSet.new({ "keys" => [key.public_jwk] })

    assert_equal ["static"], kids(source.jwk_set)
    assert_equal ["static"], kids(source.jwk_set(refresh: true))
    assert_equal ["static"], kids(StaticJwkSet.new(source.keys).keys)
  end

  def test_fetches_jwk_set_once_and_serves_it_from_the_cache
    transmitter = TestTransmitter.new
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)

    assert_equal 0, transmitter.requests, "nothing is fetched before the first use"
    assert_equal ["test-key"], kids(source.jwk_set)
    assert_equal ["test-key"], kids(source.jwk_set)
    assert_equal 1, transmitter.requests
    assert_equal DEFAULT_CACHE_LIFETIME, source.cache_lifetime
    assert_equal DEFAULT_REFRESH_RATE_LIMIT, source.refresh_rate_limit
  end

  def test_fetches_jwk_set_again_after_the_cache_lifetime
    transmitter = TestTransmitter.new
    clock = EasySsf::Testing::ManualClock.new
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url, cache_lifetime: 300, clock: clock)
    source.jwk_set
    rotated = EasySsf::Testing.generate_key(2048, "rotated")
    transmitter.publish_jwks(rotated)
    clock.advance(299)

    assert_equal ["test-key"], kids(source.jwk_set), "still cached"
    clock.advance(2)

    assert_equal ["rotated"], kids(source.jwk_set)
    assert_equal 2, transmitter.requests
  end

  def test_refresh_for_an_unknown_key_is_rate_limited
    transmitter = TestTransmitter.new
    clock = EasySsf::Testing::ManualClock.new
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url, refresh_rate_limit: 30, clock: clock)
    source.jwk_set
    transmitter.publish_jwks(EasySsf::Testing.generate_key(2048, "rotated"))

    assert_equal ["test-key"], kids(source.jwk_set(refresh: true)), "within the rate limit no fetch happens"
    assert_equal 1, transmitter.requests
    clock.advance(31)

    assert_equal ["rotated"], kids(source.jwk_set(refresh: true))
    assert_equal 2, transmitter.requests
    assert_equal ["rotated"], kids(source.jwk_set(refresh: true)), "rate limited again"
    assert_equal 2, transmitter.requests
  end

  # The tasks and events of the Python test are threads and queues here.
  def test_concurrent_callers_wait_for_one_fetch
    transmitter = TestTransmitter.new
    started = Queue.new
    release = Queue.new
    fetch = lambda do |url|
      started << true
      release.pop
      transmitter.client.get(url).body
    end
    source = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url, fetch: fetch)
    first = Thread.new { source.jwk_set }
    started.pop
    second = Thread.new { source.jwk_set(refresh: true) }
    sleep(0.01)

    assert_predicate second, :alive?, "the second caller waits for the fetch of the first"
    release << true

    assert_equal ["test-key"], kids(first.value)
    assert_equal ["test-key"], kids(second.value)
    assert_equal 1, transmitter.requests
  end

  def test_fetch_hook_receives_the_resolved_url_and_supplies_the_document
    transmitter = TestTransmitter.new
    fetched = []
    fetch = lambda do |url|
      # the receiver wires the authorizer, retry and URI policy of the transmitter in here
      fetched << url
      JSON.generate({ "keys" => [EasySsf::Testing.generate_key(2048, "from-hook").public_jwk] })
    end
    source = HttpJwkSetSource.new(transmitter.client, -> { transmitter.jwks_url }, fetch: fetch)

    assert_equal ["from-hook"], kids(source.jwk_set)
    assert_equal [transmitter.jwks_url], fetched
    assert_equal 0, transmitter.requests, "the hook replaces the plain GET"
  end

  def test_default_fetch_asks_for_a_jwk_set_and_rejects_non_2xx_answers
    transmitter = TestTransmitter.new
    seen = []
    client = EasySsf::Testing.client_for do |request|
      seen << request
      next EasySsf::Testing::Response.new(404) if request.path.end_with?("/missing")

      EasySsf::Testing::Response.json(200, { "keys" => [transmitter.key.public_jwk] })
    end
    source = HttpJwkSetSource.new(client, "https://keys.example/certs")

    assert_equal ["test-key"], kids(source.jwk_set)
    assert_equal "application/jwk-set+json, application/json", seen[0].headers["Accept"]
    assert_equal JWK_SET_ACCEPT, seen[0].headers["Accept"]
    assert_in_delta DEFAULT_FETCH_TIMEOUT, seen[0].timeout, 0.5
    missing = HttpJwkSetSource.new(client, "https://keys.example/missing")
    unavailable = assert_raises(TransmitterUnavailableError) { missing.jwk_set }

    assert_includes unavailable.message, "status 404"
    refute_includes source.inspect, "test-key"
  end
end
