# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"
require "easy_ssf/testing"

# +NimbusSsfSetVerifierTests+ of the Java library, +receiver/set_test.go+ of the Go port,
# +tests/test_verifier.py+ of the Python port.
class VerifierTest < Minitest::Test
  include EasySsf

  TestTransmitter = EasySsf::Testing::TestTransmitter
  SigningKey = EasySsf::Testing::SigningKey
  AUDIENCE = EasySsf::Testing::AUDIENCE
  JWKS_PATH = "/realms/test/protocol/openid-connect/certs"

  # The options of the tests; the warning about ES256 stays out of the output of the tests.
  def options
    EasySsf.default_verifier_options.with(expected_audiences: [AUDIENCE], logger: Logger.new(File::NULL))
  end

  def verifier_with(transmitter, options)
    keys = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url)
    JwtVerifier.new(transmitter.issuer, keys, options)
  end

  def verifier(transmitter)
    verifier_with(transmitter, options)
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  # The error code the verifier rejects the SET with.
  def code(verifier, encoded_set, message = nil)
    assert_raises(*[RejectedError, message].compact) { verifier.verify(encoded_set) }.code
  end

  def sign(key, typ, claims)
    Testing.sign(key, typ, claims)
  end

  def sign_with(key, algorithm, typ, claims)
    Testing.sign_with(key, algorithm, typ, claims)
  end

  def b64(data)
    [data].pack("m0").tr("+/", "-_").delete("=")
  end

  # A JWS of the given header and payload (a String), RS256 signed with the key.
  def jws(header, payload, key)
    input = "#{b64(JSON.generate(header))}.#{b64(payload)}"
    "#{input}.#{b64(key.sign("SHA256", input))}"
  end

  def ec_key(curve, key_id)
    SigningKey.new(key_id, OpenSSL::PKey::EC.generate(curve))
  end

  # the SETs that must be rejected

  def test_rejects_malformed_set
    v = verifier(TestTransmitter.new)

    ["", "   ", "not.a.jwt", "a.b", "a.b.c.d", "eyJ.eyJ.sig", nil].each do |malformed|
      assert_equal ErrorCode::INVALID_REQUEST, code(v, malformed, malformed.inspect), malformed.inspect
    end
  end

  def test_rejects_set_signed_with_unknown_key
    transmitter = TestTransmitter.new
    other = Testing.generate_key(2048, "other-key")
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), sign(other, SECEVENT_JWT_TYPE, claims))
    # the same kid as the transmitter's key, another key: the signature does not verify
    forged = Testing.generate_key(2048, "test-key")

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), sign(forged, SECEVENT_JWT_TYPE, claims))
  end

  def test_rejects_unsigned_set
    transmitter = TestTransmitter.new
    unsecured = Testing.unsigned(transmitter.set_claims("CaepSessionRevoked", alice(transmitter)))

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), unsecured)
  end

  def test_rejects_algorithm_that_is_not_accepted
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    encoded_set = sign_with(transmitter.key, "RS512", SECEVENT_JWT_TYPE, claims)

    rs256 = options.with(accepted_algorithms: ["RS256"])

    assert_equal ErrorCode::INVALID_KEY, code(verifier_with(transmitter, rs256), encoded_set)
    accepting = options.with(accepted_algorithms: %w[RS256 RS512])
    verifier_with(transmitter, accepting).verify(encoded_set)
    ps = sign_with(transmitter.key, "PS256", SECEVENT_JWT_TYPE, claims)
    ps_only = options.with(accepted_algorithms: ["PS256"])
    verifier_with(transmitter, ps_only).verify(ps)
  end

  def test_refuses_algorithms_that_are_not_asymmetric
    keys = StaticJwkSet.new({ "keys" => [] })
    # EdDSA and Ed25519 are not in the Python list: this port has no Ed25519, see SUPPORTED_ALGORITHMS
    [["HS256"], ["none"], [""], %w[RS256 HS512], [], ["EdDSA"], ["Ed25519"], [nil]].each do |algorithms|
      assert_raises(ArgumentError, algorithms.inspect) do
        JwtVerifier.new("https://idp.example", keys, options.with(accepted_algorithms: algorithms))
      end
    end
    JwtVerifier.new("https://idp.example", keys, options.with(accepted_algorithms: ["RS256 "]))

    assert_equal "ES256", EasySsf.supported_algorithm(" ES256 ")
    assert_nil EasySsf.supported_algorithm("HS256")
    assert_nil EasySsf.supported_algorithm("rs256"), "algorithm names are case-sensitive"
    # the Python port asserts that both names are supported
    refute_includes SUPPORTED_ALGORITHMS, "EdDSA"
    refute_includes SUPPORTED_ALGORITHMS, "Ed25519"
  end

  def test_rejects_signing_key_below_minimum_size
    transmitter = TestTransmitter.new
    weak = Testing.generate_key(1024, "weak")
    transmitter.publish_jwks(transmitter.key, weak)
    encoded_set = sign(weak, SECEVENT_JWT_TYPE, transmitter.set_claims("CaepSessionRevoked", alice(transmitter)))

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), encoded_set)
    any_size = options.with(min_rsa_key_size: 0)
    # the jwt gem warns that it will stop verifying with such a key
    _out, _err = capture_io { verifier_with(transmitter, any_size).verify(encoded_set) }

    assert_equal 1024, EasySsf.rsa_key_bits(weak.key)
    assert_equal 1024, EasySsf.rsa_key_bits(Jwk.new(weak.public_jwk))
    assert_equal 0, EasySsf.rsa_key_bits(OpenSSL::PKey::EC.generate("prime256v1"))
  end

  def test_rejects_set_that_is_not_typed_as_security_event
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    untyped = sign(transmitter.key, nil, claims)

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), untyped)
    lenient = options.with(require_type_header: false)
    verifier_with(transmitter, lenient).verify(untyped)
    # the type is compared ignoring case
    verifier(transmitter).verify(sign(transmitter.key, "SECEVENT+JWT", claims))
  end

  def test_rejects_access_token_presented_as_set
    transmitter = TestTransmitter.new
    token = transmitter.access_token_for("alice", "session-1", Time.now.utc)

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), token)
  end

  def test_rejects_set_of_another_issuer
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iss"] = "https://evil.example"

    assert_equal ErrorCode::INVALID_ISSUER, code(verifier(transmitter), transmitter.sign_set(claims))
  end

  def test_rejects_set_for_another_audience
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = ["https://other.example"]

    assert_equal ErrorCode::INVALID_AUDIENCE, code(verifier(transmitter), transmitter.sign_set(claims))
    # one of several audiences is enough
    claims["aud"] = ["https://other.example", AUDIENCE]
    verifier(transmitter).verify(transmitter.sign_set(claims))
    # a provider decides per SET
    provided = options.with(expected_audiences: [], expected_audiences_provider: -> { ["https://other.example"] })
    claims["aud"] = AUDIENCE

    assert_equal ErrorCode::INVALID_AUDIENCE,
                 code(verifier_with(transmitter, provided), transmitter.sign_set(claims))
  end

  # The name of the Python test; there is no async here, a provider is anything that responds to
  # +call+.
  def test_audience_provider_may_be_async_and_may_not_know_the_audience_yet
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    known = false
    provider = lambda do
      raise TransmitterUnavailableError, "the stream is not registered yet" unless known

      [AUDIENCE]
    end
    v = verifier_with(transmitter, options.with(expected_audiences: [], expected_audiences_provider: provider))
    assert_raises(TransmitterUnavailableError) { v.verify(transmitter.sign_set(claims)) }
    known = true
    v.verify(transmitter.sign_set(claims))
  end

  def test_accepts_any_audience_when_none_is_expected
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"
    any_audience = options.with(expected_audiences: [])
    verifier_with(transmitter, any_audience).verify(transmitter.sign_set(claims))
    claims.delete("aud")
    token = verifier_with(transmitter, any_audience).verify(transmitter.sign_set(claims))

    assert_empty token.audience
  end

  def test_rejects_set_without_required_claims
    transmitter = TestTransmitter.new
    v = verifier(transmitter)
    %w[jti iat events].each do |claim|
      claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
      claims.delete(claim)

      assert_equal ErrorCode::INVALID_REQUEST, code(v, transmitter.sign_set(claims)), claim
    end
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["events"] = {}

    assert_equal ErrorCode::INVALID_REQUEST, code(v, transmitter.sign_set(claims))
    claims["events"] = { "e" => {} }
    claims["aud"] = 42

    assert_equal ErrorCode::INVALID_REQUEST, code(v, transmitter.sign_set(claims))
  end

  def test_rejects_set_without_top_level_subject_unless_allowed
    transmitter = TestTransmitter.new
    payload = { "subject" => Subjects.email("alice@example.com") }
    encoded_set = transmitter.sign_set(transmitter.set_claims_with_payload("CaepSessionRevoked", nil, payload))

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), encoded_set)
    legacy = options.with(subject_compatibility: SubjectCompatibilityMode::LEGACY)
    token = verifier_with(transmitter, legacy).verify(encoded_set)

    assert_nil token.subject_id
    # the name of the mode is accepted as well
    assert_equal SubjectCompatibilityMode::LEGACY, options.with(subject_compatibility: :legacy).subject_compatibility
  end

  def test_rejects_set_issued_in_the_future
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iat"] = Time.now.to_i + 120

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), transmitter.sign_set(claims))
    # within the clock skew
    claims["iat"] = Time.now.to_i + 30
    verifier(transmitter).verify(transmitter.sign_set(claims))
    # against the verifier's clock
    clock = Testing::ManualClock.new(Time.at(claims["iat"] - 120).utc)

    assert_equal ErrorCode::INVALID_REQUEST,
                 code(verifier_with(transmitter, options.with(clock: clock)), transmitter.sign_set(claims))
  end

  def test_rejects_set_whose_payload_is_not_an_object
    transmitter = TestTransmitter.new
    header = { "alg" => "RS256", "kid" => transmitter.key.key_id, "typ" => SECEVENT_JWT_TYPE }
    encoded = jws(header, "[1,2]", transmitter.key.key)

    assert_equal ErrorCode::INVALID_REQUEST, code(verifier(transmitter), encoded)
  end

  def test_rejects_set_signed_with_key_of_another_type_than_the_algorithm
    # an EC key published under the kid of the SET does not verify an RS256 signature
    transmitter = TestTransmitter.new
    transmitter.publish_jwks(ec_key("prime256v1", "ec-key"))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    forged = sign(transmitter.key.with_key_id("ec-key"), SECEVENT_JWT_TYPE, claims)

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), forged)
  end

  # Not in the Python suite: an EC key verifies the ES algorithm of its curve only.
  def test_rejects_set_signed_with_ec_key_of_another_curve_than_the_algorithm
    transmitter = TestTransmitter.new
    p384 = ec_key("secp384r1", "ec")
    transmitter.publish_jwks(p384)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    both = verifier_with(transmitter, options.with(accepted_algorithms: %w[ES256 ES384]))

    assert_equal ErrorCode::INVALID_KEY, code(both, sign_with(p384, "ES256", SECEVENT_JWT_TYPE, claims))
    both.verify(sign_with(p384, "ES384", SECEVENT_JWT_TYPE, claims))
  end

  # Not in the Python suite: what the header and the encoding of a SET must be.
  def test_rejects_set_with_malformed_or_critical_header
    transmitter = TestTransmitter.new
    v = verifier(transmitter)
    key = transmitter.key.key
    payload = JSON.generate(transmitter.set_claims("CaepSessionRevoked", alice(transmitter)))
    header = { "alg" => "RS256", "kid" => transmitter.key.key_id, "typ" => SECEVENT_JWT_TYPE }
    valid = jws(header, payload, key)
    v.verify(valid)
    v.verify(" #{valid}\n")
    v.verify(jws(header.merge("x-unknown" => 1, "b64" => true), payload, key))

    # RFC 7515, section 4.1.11, and the unencoded payload of RFC 7797
    assert_equal ErrorCode::INVALID_REQUEST, code(v, jws(header.merge("crit" => ["exp"], "exp" => 1), payload, key))
    assert_equal ErrorCode::INVALID_REQUEST, code(v, jws(header.merge("crit" => ["b64"], "b64" => false), payload, key))
    assert_equal ErrorCode::INVALID_REQUEST, code(v, jws(header.merge("b64" => false), payload, key))
    assert_equal ErrorCode::INVALID_REQUEST, code(v, jws(header.merge("kid" => 7), payload, key))
    # no alg, an alg that is not a string, none and a symmetric algorithm
    assert_equal ErrorCode::INVALID_REQUEST, code(v, jws(header.except("alg"), payload, key))
    [7, nil, "none", "None", "HS256", "rs256"].each do |alg|
      assert_equal ErrorCode::INVALID_KEY, code(v, jws(header.merge("alg" => alg), payload, key)), alg.inspect
    end
    # an HS256 signature made with the public key as the secret
    input = "#{b64(JSON.generate(header.merge("alg" => "HS256")))}.#{b64(payload)}"
    confused = "#{input}.#{b64(OpenSSL::HMAC.digest("SHA256", key.public_to_pem, input))}"

    assert_equal ErrorCode::INVALID_KEY, code(v, confused)
    # a header that is no JSON object
    assert_equal ErrorCode::INVALID_REQUEST, code(v, "#{b64('["alg"]')}.#{b64(payload)}.c2ln")
    # padding, the other alphabet and characters outside of it are not base64url
    head, body, signature = valid.split(".")

    assert_equal ErrorCode::INVALID_REQUEST, code(v, "#{head}=.#{body}.#{signature}")
    assert_equal ErrorCode::INVALID_REQUEST, code(v, "#{head}.#{body}+.#{signature}")
    assert_equal ErrorCode::INVALID_REQUEST, code(v, "#{head}.#{body}.#{signature}é")
    assert_equal ErrorCode::INVALID_KEY, code(v, "#{head}.#{body}.#{signature}=")
    assert_equal ErrorCode::INVALID_KEY, code(v, "#{head}.#{body}.#{signature[0..-5]}")
    # the payload is covered by the signature
    tampered = b64(payload.sub("alice", "admin"))

    assert_equal ErrorCode::INVALID_KEY, code(v, "#{head}.#{tampered}.#{signature}")
    # a SET beyond the maximum size
    assert_equal ErrorCode::INVALID_REQUEST, code(v, "#{head}.#{"A" * (MAX_SET_SIZE + 4)}.#{signature}")
  end

  def test_selects_the_key_by_kid_and_needs_an_unambiguous_set_without_one
    transmitter = TestTransmitter.new
    other = Testing.generate_key(2048, "other")
    transmitter.publish_jwks(other, transmitter.key)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    verifier(transmitter).verify(transmitter.sign_set(claims))
    # without a kid, two usable keys are ambiguous
    without_kid = sign_with(transmitter.key.key, "RS256", SECEVENT_JWT_TYPE, claims)

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), without_kid)
    transmitter.publish_jwks(transmitter.key)
    verifier(transmitter).verify(without_kid)
    # a key marked for encryption, or for another algorithm, is not a signing key
    enc = transmitter.key.public_jwk.merge("use" => "enc")
    rs512 = transmitter.key.public_jwk.merge("alg" => "RS512")
    transmitter.publish_document(JWKS_PATH, JSON.generate({ "keys" => [enc, rs512] }))

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), transmitter.sign_set(claims))
  end

  # the SETs that are accepted

  def test_verifies_set
    transmitter = TestTransmitter.new
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    token = verifier(transmitter).verify(encoded_set)

    assert_equal transmitter.issuer, token.issuer
    assert_equal AUDIENCE, token.audience[0]
    assert_includes token.events, EventTypes::CAEP_SESSION_REVOKED
    assert_equal "alice", token.subject_id["sub"]
  end

  # The name of the Python test, where SETs signed with an Ed25519 key verify under the names
  # EdDSA and Ed25519. This port has no Ed25519 (the jwt gem needs an extension gem for it): the
  # OKP key is skipped when the JWK Set is read and a SET that names either algorithm is rejected
  # as signed with an algorithm that is not accepted.
  def test_verifies_set_signed_with_ec_and_ed25519_keys_under_both_eddsa_names
    transmitter = TestTransmitter.new
    ec = ec_key("prime256v1", "ec")
    ed = OpenSSL::PKey.generate_key("ED25519")
    ed_jwk = { "kty" => "OKP", "crv" => "Ed25519", "x" => b64(ed.raw_public_key), "kid" => "ed", "use" => "sig" }
    transmitter.publish_jwks(ec, ed_jwk)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    es = verifier_with(transmitter, options.with(accepted_algorithms: ["ES256"]))
    es.verify(sign_with(ec, "ES256", SECEVENT_JWT_TYPE, claims))

    assert_equal ErrorCode::INVALID_KEY, code(es, transmitter.sign_set(claims))
    %w[EdDSA Ed25519].each do |named|
      header = { "alg" => named, "kid" => "ed", "typ" => SECEVENT_JWT_TYPE }
      input = "#{b64(JSON.generate(header))}.#{b64(JSON.generate(claims))}"
      encoded_set = "#{input}.#{b64(ed.sign(nil, input))}"

      assert_equal ErrorCode::INVALID_KEY, code(es, encoded_set), named
      assert_raises(ArgumentError, named) { verifier_with(transmitter, options.with(accepted_algorithms: [named])) }
    end
  end

  def test_unreachable_jwk_set_is_reported_as_unavailable
    transmitter = TestTransmitter.new
    transmitter.remove_document(JWKS_PATH)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    v = verifier(transmitter)
    assert_raises(TransmitterUnavailableError) { v.verify(encoded_set) }
    # not cached: the next SET fetches again
    transmitter.publish_jwks(transmitter.key)
    v.verify(encoded_set)
  end

  def test_fetches_the_jwk_set_again_for_an_unknown_key_but_rate_limited
    transmitter = TestTransmitter.new
    clock = Testing::ManualClock.new
    keys = HttpJwkSetSource.new(transmitter.client, transmitter.jwks_url, refresh_rate_limit: 30, clock: clock)
    v = JwtVerifier.new(transmitter.issuer, keys, options)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    v.verify(encoded_set)
    fetches = transmitter.requests

    # the transmitter rotates its key: the first SET with the new kid triggers a fetch
    rotated = Testing.generate_key(2048, "rotated")
    transmitter.publish_jwks(rotated)
    signed_with_rotated = sign(
      rotated, SECEVENT_JWT_TYPE, transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    )

    assert_equal ErrorCode::INVALID_KEY, code(v, signed_with_rotated)
    assert_equal fetches, transmitter.requests, "within the rate limit no fetch happens"
    clock.advance(31)
    v.verify(signed_with_rotated)

    assert_equal fetches + 1, transmitter.requests
    # and the old key is gone
    assert_equal ErrorCode::INVALID_KEY, code(v, encoded_set)
  end

  def test_jwk_set_location_is_resolved_from_the_metadata_on_first_use
    transmitter = TestTransmitter.new
    resolve = lambda do
      response = transmitter.client.get("https://transmitter.example/.well-known/ssf-configuration/realms/test")
      JSON.parse(response.body)["jwks_uri"]
    end
    keys = HttpJwkSetSource.new(transmitter.client, resolve)
    v = JwtVerifier.new(transmitter.issuer, keys, options)

    assert_equal 0, transmitter.requests, "nothing is fetched before the first SET"
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    v.verify(encoded_set)

    assert_equal 2, transmitter.requests, "metadata and JWK Set"
    v.verify(encoded_set)

    assert_equal 2, transmitter.requests, "both are cached"
  end

  def test_verifies_with_static_keys
    transmitter = TestTransmitter.new
    v = JwtVerifier.new(transmitter.issuer, StaticJwkSet.new({ "keys" => [transmitter.key.public_jwk] }), options)
    token = v.verify(transmitter.set("CaepSessionRevoked", alice(transmitter)))

    assert_equal transmitter.issuer, token.issuer
    assert_equal transmitter.issuer, v.issuer
    assert_equal [AUDIENCE], v.options.expected_audiences
  end

  def test_accepts_set_built_with_the_builder_and_signed_with_the_signer
    transmitter = TestTransmitter.new
    payload = Caep.new_payload
                  .event_timestamp(Time.now.utc)
                  .initiating_entity("admin")
                  .reason_admin("en", "Policy")
                  .build
    subject = Subjects.complex_subject(
      user: Subjects.iss_sub(transmitter.issuer, "alice"), session: Subjects.opaque("session-1")
    )
    claims = EasySsf.new_set(transmitter.issuer)
                    .audience(AUDIENCE)
                    .subject(subject)
                    .event("CaepSessionRevoked", payload)
                    .claims
    encoded = transmitter.signer.sign(claims)
    token = verifier(transmitter).verify(encoded)
    events = Caep::Event.in_token(token)

    assert_equal 1, events.length
    assert_equal Caep::Kind::SESSION_REVOKED, events[0].kind
    assert_equal "admin", events[0].initiating_entity
    assert_equal "Policy", events[0].reason_admin["en"]
  end

  # reading before verifying, and routing by issuer

  def test_reads_the_unverified_payload_and_issuer
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    encoded_set = transmitter.sign_set(claims)

    assert_equal transmitter.issuer, EasySsf.unverified_issuer(encoded_set)
    assert_equal claims["jti"], EasySsf.unverified_payload(encoded_set)["jti"]
    ["", "garbage", "a.!!!.c", "a.WyJub3QiLCJhbiIsIm9iamVjdCJd.c", nil].each do |garbage|
      assert_nil EasySsf.unverified_payload(garbage), garbage.inspect
      # nil where Python has ""
      assert_nil EasySsf.unverified_issuer(garbage), garbage.inspect
    end
  end

  def test_routes_sets_to_the_verifier_of_their_issuer
    one = TestTransmitter.new(host: "one.example")
    two = TestTransmitter.new(host: "two.example")
    routing = IssuerRoutingVerifier.new({ one.issuer => verifier(one), two.issuer => verifier(two) })

    assert_equal one.issuer, routing.verify(one.set("CaepSessionRevoked", alice(one))).issuer
    assert_equal two.issuer, routing.verify(two.set("CaepSessionRevoked", alice(two))).issuer
    claims = one.set_claims("CaepSessionRevoked", alice(one))
    claims["iss"] = "https://unknown.example"

    assert_equal ErrorCode::INVALID_ISSUER, code(routing, one.sign_set(claims))
    assert_equal ErrorCode::INVALID_ISSUER, code(routing, "garbage")
    # the verifier of the issuer checks the issuer again: a SET that claims another known issuer
    claims["iss"] = two.issuer
    claims["aud"] = "https://other.example"

    assert_equal ErrorCode::INVALID_AUDIENCE, code(routing, one.sign_set(claims)), "verified by the verifier of two"
    assert_equal [one.issuer, two.issuer].sort, routing.issuers.sort
  end

  # The warning names ES256 only: this port has no EdDSA (see SUPPORTED_ALGORITHMS).
  def test_accepts_rsa_and_the_larger_curves_by_default
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))

    assert_equal EasySsf::DEFAULT_ACCEPTED_ALGORITHMS, EasySsf.default_verifier_options.accepted_algorithms
    %w[RS256 RS384 RS512 PS256 PS384 PS512].each do |algorithm|
      verifier(transmitter).verify(sign_with(transmitter.key, algorithm, SECEVENT_JWT_TYPE, claims))
    end
    p384 = ec_key("secp384r1", "ec")
    transmitter.publish_jwks(p384)
    verifier(transmitter).verify(sign_with(p384, "ES384", SECEVENT_JWT_TYPE, claims))
    # the algorithms on 256-bit curves are being deprecated: only when asked for, with a warning
    p256 = ec_key("prime256v1", "ec")
    transmitter.publish_jwks(p256)
    es256 = sign_with(p256, "ES256", SECEVENT_JWT_TYPE, claims)

    assert_equal ErrorCode::INVALID_KEY, code(verifier(transmitter), es256)
    log = StringIO.new
    logging = options.with(logger: Logger.new(log))
    asked = verifier_with(transmitter, logging.with(accepted_algorithms: %w[RS256 ES256]))
    asked.verify(es256)

    assert_includes log.string, "256-bit elliptic curves"
    assert_includes log.string, "algorithms=ES256"
    log.truncate(0)
    verifier_with(transmitter, logging.with(accepted_algorithms: %w[RS256 ES384]))

    assert_empty log.string
  end

  def test_rejects_set_with_a_jti_the_stores_cannot_keep
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["jti"] = "a" * EasySsf::MAX_JTI_LENGTH
    verifier(transmitter).verify(transmitter.sign_set(claims))
    claims["jti"] = "a" * (EasySsf::MAX_JTI_LENGTH + 1)
    rejected = assert_raises(RejectedError) { verifier(transmitter).verify(transmitter.sign_set(claims)) }

    assert_includes rejected.message, "255"
    assert_equal ErrorCode::INVALID_REQUEST, rejected.code
  end

  # The claims as JSON text in which the placeholder is an escaped surrogate without its pair,
  # which no JSON writer produces (RFC 8259, section 8.2).
  def not_unicode(claims)
    JSON.generate(claims).gsub("PLACEHOLDER", "\\uD800")
  end

  def test_rejects_text_that_is_not_unicode_wherever_it_is
    transmitter = TestTransmitter.new
    v = verifier(transmitter)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    invalid = ErrorCode::INVALID_REQUEST

    assert_equal invalid, code(v, transmitter.sign_set(not_unicode(claims.merge("jti" => "PLACEHOLDER"))))
    # in a claim the verifier does not read
    assert_equal invalid, code(v, transmitter.sign_set(not_unicode(claims.merge("txn" => "txn-PLACEHOLDER"))))
    # inside an event, as a value and as the name of a member
    [{ "reason_admin" => { "en" => ["PLACEHOLDER"] } }, { "PLACEHOLDER" => 1 }].each do |payload|
      with_payload = transmitter.set_claims_with_payload("CaepSessionRevoked", alice(transmitter), payload)

      assert_equal invalid, code(v, transmitter.sign_set(not_unicode(with_payload)))
    end
    # in the header, which is written by hand: JSON.generate does not write the escape
    header = { "alg" => "RS256", "typ" => SECEVENT_JWT_TYPE, "kid" => transmitter.key.key_id, "cty" => "PLACEHOLDER" }
    input = "#{b64(not_unicode(header))}.#{b64(JSON.generate(claims))}"
    signed = "#{input}.#{b64(transmitter.key.key.sign("SHA256", input))}"

    assert_equal invalid, code(v, signed)
  end

  # Ruby only: what a parser hands on, as the json gem did before 2.10 for an escaped surrogate
  # without its pair, is no valid UTF-8, and the check of the verifier is what refuses it then
  def test_tells_text_that_is_unicode_from_text_that_is_not
    lone = "\xED\xA0\x80".dup.force_encoding(Encoding::UTF_8)

    refute EasySsf::Unicode.well_formed?(lone)
    refute EasySsf::Unicode.well_formed?("\xED\xA0\x80".b)
    assert EasySsf::Unicode.well_formed?("\u{1F600}")
    assert EasySsf::Unicode.well_formed?("a\u0000b")
    refute EasySsf::Unicode.unicode?({ "events" => { "urn:x" => { "reasons" => ["ok", lone] } } })
    refute EasySsf::Unicode.unicode?({ lone => 1 })
    assert EasySsf::Unicode.unicode?({ "a" => [1, nil, true, 1.5, { "b" => "c" }] })
    assert_equal "a\uFFFDb\uFFFD", EasySsf::Unicode.storable("a\u0000b\xFF".dup.force_encoding(Encoding::UTF_8))
    assert_equal "plain", EasySsf::Unicode.storable("plain")
  end

  def test_rejects_jti_that_holds_nul
    # Unicode and valid in JSON as \u0000, but PostgreSQL keeps it in no text column
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["jti"] = "order-\u0000-1"
    rejected = assert_raises(RejectedError) { verifier(transmitter).verify(transmitter.sign_set(claims)) }

    assert_includes rejected.message, "U+0000"
    assert_equal ErrorCode::INVALID_REQUEST, rejected.code
  end

  def test_rejects_event_without_an_event_type
    # RFC 8417, section 2.2: the name of an event is a URI
    ["", "   ", "\t"].each do |name|
      transmitter = TestTransmitter.new
      claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
      claims["events"][name] = {}
      rejected = assert_raises(RejectedError, name.inspect) do
        verifier(transmitter).verify(transmitter.sign_set(claims))
      end

      assert_includes rejected.message, "without an event type"
      assert_equal ErrorCode::INVALID_REQUEST, rejected.code
    end
  end

  def test_accepts_escaped_surrogates_that_are_a_pair
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    text = JSON.generate(claims.merge("txn" => "PLACEHOLDER")).gsub("PLACEHOLDER", "\\uD83D\\uDE00")

    assert_equal "\u{1F600}", verifier(transmitter).verify(transmitter.sign_set(text)).txn
  end

  # +setOfAKeptKeyDoesNotEndAnOutageOfTheJwkSet+ of the Java library, not in the Python suite. A
  # transmitter changes its key while its JWK Set cannot be read: a SET of the new key cannot be
  # verified for now, which says nothing about the SET, and a SET of the key that is still kept
  # is verified meanwhile, which says nothing about the JWK Set either. Here the source of the
  # keys remembers when it last read them, and nothing else, so there is no state a verified SET
  # could reset. Changed: the keys are read again for an unknown key at most once per rate limit
  # counted from the last time they were read, the first time included, so the clock is moved
  # past it; within it the SET of the new key is refused with invalid_key, as in the Python port.
  def test_set_of_a_kept_key_does_not_end_an_outage_of_the_jwk_set
    transmitter = TestTransmitter.new
    clock = Testing::ManualClock.new
    away = false
    client = Testing.client_for(transmitter) do |request|
      raise Faraday::ConnectionFailed, "away" if away && request.url.to_s == transmitter.jwks_url
    end
    keys = HttpJwkSetSource.new(client, transmitter.jwks_url, refresh_rate_limit: 30, clock: clock)
    v = JwtVerifier.new(transmitter.issuer, keys, options)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    of_kept_key = transmitter.sign_set(claims)
    of_new_key = sign(Testing.generate_key(2048, "rotated"), SECEVENT_JWT_TYPE, claims)
    v.verify(of_kept_key)
    away = true

    assert_equal ErrorCode::INVALID_KEY, code(v, of_new_key), "within the rate limit the keys are not read again"
    clock.advance(31)
    assert_raises(TransmitterUnavailableError) { v.verify(of_new_key) }
    v.verify(of_kept_key)
    assert_raises(TransmitterUnavailableError) { v.verify(of_new_key) }
  end

  def test_knows_its_issuer_only
    transmitter = TestTransmitter.new
    v = verifier(transmitter)

    assert_kind_of EasySsf::KnowsIssuer, v
    assert v.knows_issuer?(transmitter.issuer)
    refute v.knows_issuer?("https://other.example")
    refute v.knows_issuer?("")
    refute v.knows_issuer?(nil)
    routing = IssuerRoutingVerifier.new({ transmitter.issuer => v })

    assert_kind_of EasySsf::KnowsIssuer, routing
    assert routing.knows_issuer?(transmitter.issuer)
    refute routing.knows_issuer?("https://other.example")
    refute routing.knows_issuer?("")
    refute routing.knows_issuer?(nil)
  end

  # SsfSetPolicy, SsfSetMaxAgePolicy and SsfSetPolicies

  NOON = Time.utc(2026, 6, 1, 12, 0)
  MINUTE = 60
  HOUR = 3600

  def token_at(issued_at, *events)
    EventToken.from_claims(
      { "iss" => "https://transmitter.example", "jti" => EasySsf.new_jti, "iat" => issued_at.to_i,
        "events" => events.to_h { |event| [EventTypes.resolve(event), {}] } }
    )
  end

  def refused(policy, token)
    rejected = assert_raises(RejectedError) { policy.check(token) }

    assert_equal ErrorCode::INVALID_REQUEST, rejected.code
    rejected
  end

  def test_rejects_set_that_is_older_than_it_may_be
    transmitter = TestTransmitter.new
    v = verifier(transmitter)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    hour_old = transmitter.sign_set(claims.merge("iat" => Time.now.to_i - 3600))
    # any age unless a policy says otherwise
    v.verify(hour_old)
    v.add_policy(MaxAgePolicy.new(30 * MINUTE))

    assert_equal ErrorCode::INVALID_REQUEST, code(v, hour_old)
    v.verify(transmitter.sign_set(claims))
  end

  def test_set_is_held_to_the_age_of_its_event_type_then_of_its_family_then_of_all
    clock = Testing::ManualClock.new(NOON)
    policy = MaxAgePolicy.new(6 * HOUR, by_family: { EventFamily::CAEP => HOUR },
                                        by_event_type: { "CaepSessionRevoked" => 5 * MINUTE }, clock: clock)

    assert_equal 5 * MINUTE, policy.max_age_of(EventTypes::CAEP_SESSION_REVOKED)
    assert_equal HOUR, policy.max_age_of("CaepCredentialChange")
    assert_equal 6 * HOUR, policy.max_age_of("RiscAccountDisabled")
    assert_equal 6 * HOUR, policy.max_age_of("https://events.example/custom")

    policy.check(token_at(NOON - 299, "CaepSessionRevoked"))

    assert_includes refused(policy, token_at(NOON - 301, "CaepSessionRevoked")).description, "CaepSessionRevoked"
    policy.check(token_at(NOON - 3599, "CaepCredentialChange"))
    refused(policy, token_at(NOON - 3601, "CaepCredentialChange"))
    policy.check(token_at(NOON - 3601, "RiscAccountDisabled"))
    refused(policy, token_at(NOON - (7 * HOUR), "RiscAccountDisabled"))
    # a SET with several events is held to the shortest of their ages
    several = token_at(NOON - 301, "RiscAccountDisabled", "CaepSessionRevoked")

    assert_includes refused(policy, several).description, "CaepSessionRevoked"

    # nothing said of an event: any age
    caep_only = MaxAgePolicy.new(by_family: { EventFamily::CAEP => HOUR }, clock: clock)

    assert_nil caep_only.max_age_of("RiscAccountDisabled")
    caep_only.check(token_at(NOON - (30 * 24 * HOUR), "RiscAccountDisabled"))

    refute_predicate caep_only, :empty?

    # the event types of a profile the library has no family for, by what their URIs start with:
    # the longest start counts, and an event type comes before it
    wise = "https://schemas.openid.net/secevent/wise/event-type/"
    by_namespace = MaxAgePolicy.new(
      6 * HOUR,
      by_namespace: { "https://schemas.openid.net/secevent/" => 2 * HOUR, wise => 10 * MINUTE },
      by_event_type: { "#{wise}credential-compromised" => MINUTE }, clock: clock
    )

    assert_equal 10 * MINUTE, by_namespace.max_age_of("#{wise}workload-disabled")
    assert_equal MINUTE, by_namespace.max_age_of("#{wise}credential-compromised")
    assert_equal 2 * HOUR, by_namespace.max_age_of("CaepSessionRevoked")
    assert_equal 6 * HOUR, by_namespace.max_age_of("https://events.example/custom")
    assert_includes refused(by_namespace, token_at(NOON - 601, "#{wise}workload-disabled")).description,
                    "workload-disabled"
  end

  def test_max_age_policy_reads_the_names_a_configuration_has
    wise = "https://schemas.openid.net/secevent/wise/event-type/"
    EventFamily.register("wise", wise)
    by_name = MaxAgePolicy.of_names(
      nil,
      { "caep" => HOUR, "WISE" => 30 * MINUTE, "https://events.example/billing/" => 20 * MINUTE,
        "urn:example:events:" => 15 * MINUTE, "CaepSessionRevoked" => 5 * MINUTE }
    )

    assert_equal HOUR, by_name.max_age_of("CaepCredentialChange")
    assert_equal 30 * MINUTE, by_name.max_age_of("#{wise}workload-disabled")
    assert_equal 20 * MINUTE, by_name.max_age_of("https://events.example/billing/invoice-paid")
    assert_equal 15 * MINUTE, by_name.max_age_of("urn:example:events:thing")
    assert_equal 5 * MINUTE, by_name.max_age_of("CaepSessionRevoked")
    assert_nil by_name.max_age_of("RiscAccountDisabled")
    # a configuration does not always keep the case of an alias
    lower = MaxAgePolicy.of_names(nil, { "caepsessionrevoked" => 5 * MINUTE })

    assert_equal 5 * MINUTE, lower.max_age_of(EventTypes::CAEP_SESSION_REVOKED)
    # and a name that is no event type would be a limit for nothing
    no_name = assert_raises(ArgumentError) { MaxAgePolicy.of_names(nil, { "CaepSesionRevoked" => 5 * MINUTE }) }

    assert_includes no_name.message, "CaepSesionRevoked"
    no_alias = assert_raises(ArgumentError) { MaxAgePolicy.new(by_event_type: { "NoSuchAlias" => 5 * MINUTE }) }

    assert_includes no_alias.message, "NoSuchAlias"
    # nor is what ends like a namespace and is the start of no URI
    ["foo/", "/", ":", "caep events:", "1abc:"].each do |no_namespace|
      refused = assert_raises(ArgumentError) { MaxAgePolicy.of_names(nil, { no_namespace => 5 * MINUTE }) }

      assert_includes refused.message, no_namespace
      assert_raises(ArgumentError) { MaxAgePolicy.new(by_namespace: { no_namespace => 5 * MINUTE }) }
    end
    assert_raises(ArgumentError) { MaxAgePolicy.new(by_namespace: { "schemas.openid.net/secevent/" => 5 * MINUTE }) }
    assert_predicate MaxAgePolicy.new, :empty?
    assert_includes assert_raises(ArgumentError) { MaxAgePolicy.new(0) }.message, "positive"
  end

  def test_two_max_age_policies_with_the_same_limits_are_equal
    clock = Testing::ManualClock.new(NOON)
    one = MaxAgePolicy.new(HOUR, by_event_type: { "CaepSessionRevoked" => 5 * MINUTE }, clock: clock)
    same = MaxAgePolicy.of_names(HOUR, { "caepsessionrevoked" => 5 * MINUTE }, clock: clock)

    assert_equal one, same
    assert_equal one.hash, same.hash
    refute_equal one, MaxAgePolicy.new(2 * HOUR, clock: clock)
    refute_equal one, MaxAgePolicy.new(HOUR, by_event_type: { "CaepSessionRevoked" => 5 * MINUTE },
                                             clock: Testing::ManualClock.new(NOON))
  end

  # A policy of an application.
  class NoCredentialChanges
    include EasySsf::SetPolicy

    attr_reader :asked

    def initialize
      @asked = []
    end

    def check(token)
      @asked << token.jti
      return unless token.events.key?(EasySsf::EventTypes::CAEP_CREDENTIAL_CHANGE)

      raise EasySsf::RejectedError.new(EasySsf::ErrorCode::ACCESS_DENIED, "No credential changes from this transmitter")
    end
  end

  def test_policy_of_the_application_is_asked_about_a_verified_set
    transmitter = TestTransmitter.new
    v = verifier(transmitter)
    policy = NoCredentialChanges.new
    v.add_policy(policy)
    v.verify(transmitter.set("CaepSessionRevoked", alice(transmitter)))

    assert_equal ErrorCode::ACCESS_DENIED, code(v, transmitter.set("CaepCredentialChange", alice(transmitter)))
    assert_equal 2, policy.asked.length
    # not about one that is no SET of the transmitter
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))

    assert_equal ErrorCode::INVALID_ISSUER, code(v, transmitter.sign_set(claims.merge("iss" => "https://other.example")))
    assert_equal 2, policy.asked.length
    assert v.remove_policy(policy)
    refute v.remove_policy(policy)
    v.verify(transmitter.set("CaepCredentialChange", alice(transmitter)))
  end

  # Ruby only: a policy may be anything that responds to call
  def test_proc_is_a_policy
    transmitter = TestTransmitter.new
    v = verifier_with(transmitter, options.with(policies: [
                                                  lambda { |token|
                                                    raise RejectedError.new(ErrorCode::ACCESS_DENIED, "no") if token.txn
                                                  }
                                                ]))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    v.verify(transmitter.sign_set(claims))

    assert_equal ErrorCode::ACCESS_DENIED, code(v, transmitter.sign_set(claims.merge("txn" => "t")))
  end

  # A verifier of an application, which has no way of its own to take policies.
  class OtherVerifier
    include EasySsf::Verifier

    def initialize(test)
      @test = test
    end

    def knows_issuer?(issuer)
      issuer == "https://transmitter.example"
    end

    def verify(encoded_set)
      @test.token_at(Time.now.utc, encoded_set)
    end
  end

  def test_policies_are_asked_about_what_another_verifier_has_verified
    first = NoCredentialChanges.new
    second = NoCredentialChanges.new
    v = EasySsf.with_policies(OtherVerifier.new(self), [first, second])

    assert_kind_of PolicyVerifier, v
    assert_kind_of KnowsIssuer, v
    assert v.knows_issuer?("https://transmitter.example")
    refute v.knows_issuer?("https://made-up.example")
    v.verify("CaepSessionRevoked")

    assert_equal [1, 1], [first.asked.length, second.asked.length], "in order, each once"
    assert_raises(RejectedError) { v.verify("CaepCredentialChange") }
    assert_equal [2, 1], [first.asked.length, second.asked.length], "the first refusal ends it"
  end

  def test_policy_that_refuses_is_asked_around_a_verifier_of_another_kind
    other = OtherVerifier.new(self)
    late = Testing::ManualClock.new(NOON + (900 * 24 * HOUR * 10))
    applied = EasySsf.apply_policies(other, [MaxAgePolicy.new(5 * MINUTE, clock: late)])

    refute_same other, applied
    assert_raises(RejectedError) { applied.verify("CaepSessionRevoked") }
  end

  def test_verifier_that_another_one_is_put_around_keeps_its_policies
    transmitter = TestTransmitter.new
    inner = verifier(transmitter)
    own = NoCredentialChanges.new
    inner.add_policy(own)
    outer = EasySsf.with_policies(inner, [NoCredentialChanges.new])

    assert_equal [own], inner.policies, "the verifier inside lost what it demands"
    assert_equal ErrorCode::ACCESS_DENIED, code(inner, transmitter.set("CaepCredentialChange", alice(transmitter)))
    assert_raises(RejectedError) { outer.verify(transmitter.set("CaepCredentialChange", alice(transmitter))) }
  end

  def test_verifier_of_the_library_is_not_given_an_age_limit_it_has_a_second_time
    clock = Testing::ManualClock.new(NOON)
    v = verifier(TestTransmitter.new)
    v.add_policy(MaxAgePolicy.new(HOUR, clock: clock))

    assert_same v, EasySsf.apply_policies(v, [MaxAgePolicy.new(HOUR, clock: clock)])
    assert_equal 1, v.policies.length
  end

  def test_verifier_of_the_library_that_has_another_age_limit_is_given_the_one_of_the_configuration_as_well
    clock = Testing::ManualClock.new(NOON)
    v = verifier(TestTransmitter.new)
    v.add_policy(MaxAgePolicy.new(HOUR, clock: clock))

    assert_same v, EasySsf.apply_policies(v, [MaxAgePolicy.new(5 * MINUTE, clock: clock)])
    assert_equal 2, v.policies.length, "the limit of the configuration was dropped for another one"
  end

  def test_verifier_is_left_as_it_is_when_nothing_is_demanded
    other = OtherVerifier.new(self)

    assert_same other, EasySsf.apply_policies(other, [])
    v = verifier(TestTransmitter.new)

    assert_same v, EasySsf.apply_policies(v, [])
    assert_empty v.policies
  end
end
