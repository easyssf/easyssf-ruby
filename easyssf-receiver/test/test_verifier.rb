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
end
