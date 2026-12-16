# frozen_string_literal: true

require "test_helper"
require "easyssf/core"
require "easyssf/core/signing"

# The keys are OpenSSL::PKey objects where Python has the keys of joserfc, the key id is a
# required keyword argument, and Ed25519 (EdDSA) is not supported: see the comments of the tests
# that differ from the Python ones for that.
class SigningTest < Minitest::Test
  Signing = EasySsf::Signing
  Signer = EasySsf::Signing::Signer

  RSA_KEY = OpenSSL::PKey::RSA.generate(2048)

  def claims
    EasySsf.new_set("https://idp.example").event("CaepSessionRevoked").claims
  end

  # Verifies the signature with the public JWK of the signer; the payload and the header.
  def verify(signer, encoded)
    public_key = JWT::JWK.new(signer.public_jwk).verify_key
    token = JWT::EncodedToken.new(encoded)
    token.verify_signature!(algorithm: signer.algorithm, key: public_key)
    [token.unverified_payload, token.header]
  end

  def test_signs_set_with_rsa_key_typed_secevent_jwt_and_key_id
    signer = Signer.new(RSA_KEY, key_id: "rsa-1")

    assert_equal "RS256", signer.algorithm
    decoded, header = verify(signer, signer.sign(claims))

    assert_equal "rsa-1", header["kid"]
    assert_equal Signing::SECEVENT_JWT_TYPE, header["typ"]
    assert_equal "https://idp.example", decoded["iss"]
    jwk = signer.public_jwk

    assert_equal "rsa-1", jwk["kid"]
    assert_equal "RS256", jwk["alg"]
    assert_equal "sig", jwk["use"]
    refute jwk.key?("d")
    assert(jwk.keys.all?(String))
  end

  # Python signs with an Ed25519 key as well; EdDSA is not supported by the Ruby port (the jwt gem
  # needs an extension gem for it), so the second signer is an ECDSA one on P-384 and an Ed25519
  # key is refused.
  def test_signs_with_ecdsa_and_ed25519_keys
    ec_signer = Signer.new(OpenSSL::PKey::EC.generate("prime256v1"), key_id: "ec-1")

    assert_equal "ES256", ec_signer.algorithm
    other_signer = Signer.new(OpenSSL::PKey::EC.generate("secp384r1"), key_id: "ec-2")

    assert_equal "ES384", other_signer.algorithm
    [ec_signer, other_signer].each do |signer|
      decoded, header = verify(signer, signer.sign_typed(Signing::JWT_TYPE, { "sub" => "alice" }))

      assert_equal "alice", decoded["sub"]
      assert_equal "JWT", header["typ"]
    end
    keys = Signing.jwk_set(ec_signer, other_signer)["keys"]

    assert_equal 2, keys.length
    assert_equal "ec-1", keys[0]["kid"]
    assert_equal "ES384", keys[1]["alg"]
    refute verify(ec_signer, ec_signer.sign_typed("", { "sub" => "x" }))[1].key?("typ")
    refute verify(ec_signer, ec_signer.sign_typed(nil, { "sub" => "x" }))[1].key?("typ")
    error = assert_raises(ArgumentError) { Signer.new(OpenSSL::PKey.generate_key("ED25519"), key_id: "ed-1") }

    assert_match(/unsupported key type/, error.message)
  end

  # Python takes the key id of the key if none is given; an OpenSSL key has none, so the key id is
  # always given here.
  def test_takes_the_key_id_of_the_key_and_other_algorithms_of_the_family
    signer = Signer.new(RSA_KEY, key_id: "from-key", algorithm: "PS256")

    assert_equal "from-key", signer.key_id
    assert_equal "PS256", signer.algorithm
    assert_equal "PS256", verify(signer, signer.sign(claims))[1]["alg"]
    assert_equal "ES512", Signer.new(OpenSSL::PKey::EC.generate("secp521r1"), key_id: "ec").algorithm
  end

  def test_refuses_weak_keys_mismatched_algorithms_and_missing_key_id
    error = assert_raises(ArgumentError) { Signer.new(OpenSSL::PKey::RSA.generate(1024), key_id: "weak") }

    assert_match(/2048/, error.message)
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    error = assert_raises(ArgumentError) { Signer.new(ec, key_id: "ec", algorithm: "RS256") }

    assert_match(/does not fit/, error.message)
    error = assert_raises(ArgumentError) { Signer.new(ec, key_id: "") }

    assert_match(/key id/, error.message)
    error = assert_raises(ArgumentError) { Signer.new(ec, key_id: nil) }

    assert_match(/key id/, error.message)
    error = assert_raises(ArgumentError) { Signer.new(RSA_KEY.public_key, key_id: "pub") }

    assert_match(/private/, error.message)
    ec_public = OpenSSL::PKey.read(ec.public_to_der)
    error = assert_raises(ArgumentError) { Signer.new(ec_public, key_id: "pub") }

    assert_match(/private/, error.message)
    error = assert_raises(ArgumentError) { Signer.new("not a key", key_id: "x") }

    assert_match(/unsupported key type/, error.message)
  end
end
