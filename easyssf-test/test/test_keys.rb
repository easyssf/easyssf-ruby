# frozen_string_literal: true

require "test_helper"
require "easy_ssf/testing"

class KeysTest < Minitest::Test
  include EasySsf::Testing::Waiting

  T = EasySsf::Testing
  SECEVENT_JWT_TYPE = EasySsf::Signing::SECEVENT_JWT_TYPE

  def test_shared_key_is_one_key_per_process
    assert_same T.shared_key, T.shared_key
    assert_equal "test-key", T.shared_key.key_id
    assert_instance_of OpenSSL::PKey::RSA, T.shared_key.key
    assert_equal 2048, T.shared_key.key.n.num_bits
    assert_same T.shared_key.key, T.shared_key.with_key_id("other").key
    assert_equal "other", T.shared_key.with_key_id("other").key_id
    assert_equal "test-key", T.shared_key.public_jwk["kid"]
    assert_equal "sig", T.shared_key.public_jwk["use"]
    refute_includes T.shared_key.public_jwk, "d"
    assert_same T.shared_key, Array.new(4) { Thread.new { T.shared_key } }.map(&:value).uniq.first
  end

  def test_signs_with_any_key_size_and_algorithm
    claims = EasySsf.new_set("https://idp.example").event("CaepSessionRevoked").claims
    weak = T.generate_key(1024, "weak")
    compact = T.sign(weak, SECEVENT_JWT_TYPE, claims)

    assert_equal({ "alg" => "RS256", "kid" => "weak", "typ" => SECEVENT_JWT_TYPE }, header_of(compact))
    # verified with OpenSSL and the published JWK: the jwt gem warns about keys below 2048 bits
    input, _, signature = compact.rpartition(".")
    public_key = JWT::JWK.new(weak.public_jwk).verify_key

    assert public_key.verify("SHA256", signature.tr("-_", "+/").unpack1("m"), input)
    assert_equal claims, T.claims_of(compact)
    refute_includes header_of(T.sign(weak, nil, claims)), "typ"
    refute_includes header_of(T.sign(weak, "", claims)), "typ"

    ps = T.sign_with(T.shared_key, "PS256", "JWT", { "sub" => "a" })

    assert_equal "PS256", header_of(ps)["alg"]
    verify(ps, "PS256", T.shared_key.public_jwk)
    rs512 = T.sign_with(T.shared_key, "RS512", "JWT", { "sub" => "a" })
    verify(rs512, "RS512", T.shared_key.public_jwk)

    # Python takes the kid of a bare joserfc key; an OpenSSL key has none, so the key with a kid
    # is a SigningKey and a bare key gives a JWS without kid
    ec = T::SigningKey.new("ec", OpenSSL::PKey::EC.generate("prime256v1"))
    es = T.sign_with(ec, "ES256", "JWT", { "sub" => "a" })

    assert_equal({ "alg" => "ES256", "kid" => "ec", "typ" => "JWT" }, header_of(es))
    verify(es, "ES256", ec.public_jwk)

    assert_equal({ "alg" => "RS256" }, header_of(T.sign_with(T.shared_key.key, "RS256", nil, { "sub" => "a" })))
    assert_raises(ArgumentError) { T.sign_with(T.shared_key, "ES256", "JWT", {}) }
    assert_raises(ArgumentError) { T.sign_with(T.shared_key, "HS256", "JWT", {}) }

    assert_raises(ArgumentError) { T.shared_key.signer("ES256") }
    assert_raises(ArgumentError) { weak.signer }
    assert_equal "test-key", T.shared_key.signer.key_id
    assert_equal "RS256", T.shared_key.signer.algorithm
    assert_equal "ES256", ec.signer.algorithm
  end

  def test_unsigned_token_has_no_signature
    token = T.unsigned({ "iss" => "i" })

    assert_equal "", token.split(".", -1)[2]
    assert_equal({ "iss" => "i" }, T.claims_of(token))
    assert_equal({ "alg" => "none", "typ" => SECEVENT_JWT_TYPE }, header_of(token))
    assert_equal({ "alg" => "none" }, header_of(T.unsigned({ "iss" => "i" }, nil)))
    assert_raises(ArgumentError) { T.claims_of("not.a") }
    assert_raises(ArgumentError) { T.claims_of("a.#{T::Keys.b64("[1]")}.c") }
  end

  def test_manual_clock_moves_by_hand
    clock = T::ManualClock.new(Time.utc(2026, 1, 1))

    assert_equal Time.utc(2026, 1, 1), clock.call
    assert_equal Time.utc(2026, 1, 1), clock.now
    assert_equal Time.utc(2026, 1, 1, 0, 5), clock.advance(300)
    assert_equal Time.utc(2026, 1, 1, 0, 5), clock.now
    clock.set(Time.utc(2027, 1, 1))

    assert_equal 2027, clock.call.year
    assert_equal Time.utc(2026, 1, 1), T::ManualClock.new.now
    assert_predicate T::ManualClock.new(Time.at(0)).now, :utc?
  end

  def test_eventually_and_during
    counter = 0
    T.eventually(timeout: 1, what: "three ticks") { (counter += 1) >= 3 }

    assert_equal 3, counter
    T.during(duration: 0.05) { counter == 3 }
    timed_out = assert_raises(Minitest::Assertion) { T.eventually(timeout: 0.05, what: "never") { false } }

    assert_equal "Timed out waiting for: never", timed_out.message
    # the test thread waits while another one changes what it waits for, as a receiver does
    changer = Thread.new do
      sleep 0.03
      counter = 0
    end
    stopped = assert_raises(Minitest::Assertion) { during(duration: 0.5, what: "three") { counter == 3 } }

    assert_equal "Stopped holding: three", stopped.message
    changer.join
    # as a mixin
    eventually { counter.zero? }
    assert_raises(ArgumentError) { T.eventually }
    assert_raises(ArgumentError) { T.during }
  end

  private

  def header_of(compact)
    JSON.parse(compact.split(".").first.tr("-_", "+/").unpack1("m"))
  end

  def verify(compact, algorithm, jwk)
    JWT::EncodedToken.new(compact).verify_signature!(algorithm: algorithm, key: JWT::JWK.new(jwk).verify_key)
  end
end
