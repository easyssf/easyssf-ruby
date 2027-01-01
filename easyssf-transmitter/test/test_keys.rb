# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The keys of a transmitter: a key that changes while SETs signed with the one before are on
# their way. +tests/test_keys.py+ of the Python port, the tests of +SsfSetSignerRotationTests+
# of the Java proof of concept that are about rotation; what a key must be to sign is tested
# with +Signer+ in easyssf-core. Left out: the Ed25519 key of a JWK Set, which this port does not
# sign with yet.
class TransmitterKeysTest < Minitest::Test
  include TransmitterSupport

  Signer = EasySsf::Signing::Signer
  CLAIMS = { "iss" => ISSUER, "jti" => "1", "iat" => 1, "events" => {} }.freeze
  PRIVATE = %w[d p q dp dq qi oth k].freeze
  CURVES = { "P-256" => "prime256v1", "P-384" => "secp384r1" }.freeze

  def ec(key_id, curve = "P-256")
    Signer.new(OpenSSL::PKey::EC.generate(CURVES.fetch(curve)), key_id: key_id)
  end

  # The JWK of a key, with its private part or without, and with further members.
  def jwk(signer, private: false, **members)
    exported = JWT::JWK.new(signer.key, kid: signer.key_id).export(include_private: private)
    exported.transform_keys(&:to_s).merge(members.transform_keys(&:to_s))
  end

  def header_of(encoded)
    JSON.parse(encoded.split(".").first.tr("-_", "+/").unpack1("m"))
  end

  def verifies?(keys, encoded)
    header = header_of(encoded)
    published = keys.jwk_set["keys"].find { |key| key["kid"] == header["kid"] }
    return false if published.nil?

    JWT::EncodedToken.new(encoded).verify_signature!(algorithm: header["alg"], key: JWT::JWK.new(published).verify_key)
    true
  rescue JWT::DecodeError
    false
  end

  def refused(message, &)
    error = assert_raises(ArgumentError, &)

    assert_includes error.message, message
    error
  end

  # what is refused

  def test_keys_without_a_key_id_or_with_the_same_one_are_refused
    first = ec("one")
    same = ec("one")
    refused("Two keys have the key id one") { SigningKeys.new(first, [same]) }
    refused("Two keys have the key id two") { SigningKeys.new(first, [ec("two"), jwk(ec("two"))]) }
    refused("must have a key id") { SigningKeys.new(first, [jwk(ec("x")).except("kid")]) }
    refused("no JWK with a public part") do
      SigningKeys.new(first, [{ "kid" => "broken", "kty" => "EC", "crv" => "P-256", "x" => "?" }])
    end
    refused("public part") do
      SigningKeys.new(first, [{ "kid" => "secret", "kty" => "oct", "k" => "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0" }])
    end
    keys = SigningKeys.new(first, [ec("two")])
    # another key under the key id of the one that signs, or of one that is published
    refused("Two keys have the key id one") { keys.rotate(same) }
    refused("Two keys have the key id two") { keys.rotate(ec("two")) }

    assert_equal %w[one two], keys.published_key_ids
  end

  def test_reason_a_key_set_cannot_be_read_has_nothing_of_the_private_key
    private = jwk(ec("signing"), private: true)
    secret = private["d"]
    broken = private.merge("x" => "!!")
    [JSON.generate({ "keys" => [broken] }), JSON.generate({ "keys" => [private] })[0...-9], '{"keys": 1}',
     "[]"].each do |text|
      error = assert_raises(ArgumentError) { SigningKeys.of_jwk_set(text) }

      refute_includes error.message, secret
      # nor does the cause show what the parser said
      assert_nil error.cause
    end
    refused("no private key to sign with") { SigningKeys.of_jwk_set({ "keys" => [jwk(ec("public"))] }) }
  end

  # what is published

  def test_private_keys_are_never_published
    keys = SigningKeys.new(ec("signing"), [jwk(ec("retired"), private: true), ec("next", "P-384")])
    keys.rotate(ec("another"))
    published = keys.jwk_set["keys"]

    assert_equal(%w[another signing retired next], published.map { |key| key["kid"] })
    assert_empty published.flat_map(&:keys) & PRIVATE
  end

  def test_public_parts_of_signing_keys_are_for_verification
    # Python has the key that signs say what it is for as well; a Signer here is made from an
    # OpenSSL key, which says nothing of the kind, so only the published key is looked at
    before = jwk(ec("before"), private: true, key_ops: ["sign"])
    keys = SigningKeys.new(ec("signing"), [before])

    assert_equal ["verify"], keys.jwk_set["keys"][1]["key_ops"]
    # what is published as a public key says what it is for itself
    public = jwk(ec("public"), key_ops: ["verify"])

    assert_equal ["verify"], SigningKeys.new(ec("signing"), [public]).jwk_set["keys"][1]["key_ops"]
  end

  def test_first_private_key_of_a_jwk_set_signs_and_all_are_published
    # as a file for all nodes: the key before as its public part, the current one, and the next
    document = { "keys" => [jwk(ec("retired")), jwk(ec("current", "P-384"), private: true),
                            jwk(ec("next"), private: true)] }
    [document, JSON.generate(document)].each do |source|
      keys = SigningKeys.of_jwk_set(source)

      assert_equal %w[current ES384], [keys.key_id, keys.signer.algorithm]
      assert_equal %w[current retired next], keys.published_key_ids
      assert_empty keys.jwk_set["keys"].flat_map(&:keys) & PRIVATE
      assert verifies?(keys, keys.sign(CLAIMS))
    end
  end

  # a key that changes

  def test_set_signed_before_the_key_changed_is_still_verified
    second = ec("second")
    keys = SigningKeys.new(ec("first"))
    old = keys.sign(CLAIMS)

    assert_equal "first", header_of(old)["kid"]
    keys.rotate(second)
    recent = keys.sign(CLAIMS)

    assert_equal %w[second second], [keys.key_id, header_of(recent)["kid"]]
    assert_equal %w[second first], keys.published_key_ids
    # a SET that waited in the outbox while the key changed
    assert verifies?(keys, old)
    assert verifies?(keys, recent)
    # retired when its SETs are gone: from then on it verifies nothing
    assert keys.retire("first")
    refute keys.retire("first")
    refute verifies?(keys, old)
    assert verifies?(keys, recent)
    # the key that signs stays
    refute keys.retire("second")
    assert verifies?(keys, keys.sign(CLAIMS))
    # and rotating to the key that signs changes nothing
    keys.rotate(second)

    assert_equal ["second"], keys.published_key_ids
  end

  def test_key_is_published_before_it_signs_and_may_be_of_another_kind
    first = EasySsf::Testing.shared_key
    coming = ec("next", "P-384")
    keys = SigningKeys.new(Signer.new(first.key, key_id: first.key_id), [coming])

    assert_equal [first.key_id, "next"], keys.published_key_ids
    keys.rotate(coming)
    encoded = keys.sign(CLAIMS)

    assert_equal "ES384", header_of(encoded)["alg"]
    # listed once, now as the key that signs
    assert_equal ["next", first.key_id], keys.published_key_ids
    assert verifies?(keys, encoded)
  end

  def test_transmitter_signs_with_the_key_it_was_changed_to_and_publishes_both
    fixture = new_fixture
    event = Caep::Event.of("CaepSessionRevoked", {})
    user = Subjects.iss_sub(ISSUER, "user-1")
    shared = EasySsf::Testing.shared_key.key_id
    stream_id = fixture.poll_stream
    fixture.transmitter.publish(event, user)
    fixture.transmitter.signing_keys.rotate(ec("second"))
    fixture.transmitter.publish(event, user)
    sets = fixture.poll(stream_id)["sets"].values

    assert_equal([shared, "second"], sets.map { |encoded| header_of(encoded)["kid"] })
    assert_equal(["second", shared], fixture.json("GET", "/jwks", token: nil)["keys"].map { |key| key["kid"] })
    sets.each { |encoded| assert verifies?(fixture.transmitter.signing_keys, encoded) }
  end

  def test_transmitter_takes_its_keys_as_they_are_given
    keys = SigningKeys.new(ec("one"), [ec("two")])
    fixture = new_fixture(transmitter: { signer: keys })

    assert_same keys, fixture.transmitter.signing_keys
    assert_equal(%w[one two], fixture.transmitter.jwks["keys"].map { |key| key["kid"] })
  end
end
