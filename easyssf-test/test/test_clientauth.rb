# frozen_string_literal: true

require "test_helper"
require "json"
require "uri"
require "easy_ssf/testing"

# How the token endpoint of the TestTransmitter authenticates a client without a secret: the port
# of +tests/test_clientauth.py+ of +easyssf-test+ of the Python port. The keys are
# <tt>OpenSSL::PKey</tt> objects, in a SigningKey where the assertion names its key.
class ClientAuthenticationTest < Minitest::Test
  T = EasySsf::Testing
  TestTransmitter = T::TestTransmitter
  ACCESS_TOKEN = T::ACCESS_TOKEN
  CLIENT_ID = T::CLIENT_ID
  CLIENT_SECRET = T::CLIENT_SECRET
  JWT_BEARER = T::JWT_BEARER
  JWT_TYPE = T::JWT_TYPE
  PLATFORM = "https://kubernetes.example"
  WORKLOAD = "system:serviceaccount:apps:receiver"
  # one key per process, as the fixtures of the module in the Python tests
  CLIENT_KEY = T::SigningKey.new("client-key", OpenSSL::PKey::EC.generate("secp384r1"))
  OTHER_KEY = T::SigningKey.new("other-key", OpenSSL::PKey::EC.generate("secp384r1"))

  attr_reader :transmitter

  def setup
    @transmitter = TestTransmitter.new
  end

  def assertion_claims(**changes)
    claims = {
      "iss" => CLIENT_ID, "sub" => CLIENT_ID, "aud" => transmitter.token_url, "jti" => EasySsf.new_jti,
      "iat" => Time.now.to_i, "exp" => Time.now.to_i + 60
    }
    claims.merge(changes.transform_keys(&:to_s)).compact
  end

  def signed(key = CLIENT_KEY, **changes)
    T.sign_with(key, "ES384", JWT_TYPE, assertion_claims(**changes))
  end

  def post(form)
    transmitter.client.post(transmitter.token_url, URI.encode_www_form(form),
                            { "Content-Type" => "application/x-www-form-urlencoded" })
  end

  def token(assertion, **form)
    data = { "grant_type" => "client_credentials" }.merge(form.transform_keys(&:to_s))
    data.update("client_assertion_type" => JWT_BEARER, "client_assertion" => assertion) unless assertion.nil?
    post(data)
  end

  # Why the client was refused.
  def refused(assertion, **)
    response = token(assertion, **)

    assert_equal 401, response.status
    document = JSON.parse(response.body)

    assert_equal "invalid_client", document["error"]
    assert_equal document["error_description"], transmitter.client_authentication_failures.last
    document["error_description"]
  end

  def secret
    { "grant_type" => "client_credentials", "client_id" => CLIENT_ID, "client_secret" => CLIENT_SECRET }
  end

  # -- private_key_jwt --------------------------------------------------------------------------------

  def test_private_key_jwt_refuses_a_client_without_an_assertion_or_with_its_secret
    transmitter.require_private_key_jwt(CLIENT_KEY)
    required = "client_assertion_type and client_assertion are required"

    assert_equal required, refused(nil)
    assert_equal required, refused(nil, client_id: CLIENT_ID, client_secret: CLIENT_SECRET)
    assertion = signed
    wrong_type = post(
      { "grant_type" => "client_credentials", "client_assertion_type" => "jwt", "client_assertion" => assertion }
    )

    assert_equal 401, wrong_type.status
    assert_equal "client_id is wrong", refused(assertion, client_id: "another")
    assert_equal 0, transmitter.token_requests
  end

  def test_private_key_jwt_refuses_an_assertion_that_is_not_a_jws_of_the_client
    transmitter.require_private_key_jwt(CLIENT_KEY)

    assert refused("not-a-jwt").start_with?("The client assertion cannot be read")
    not_signed = "The client assertion is not signed with a key of the client"
    claims = assertion_claims

    assert_equal not_signed, refused(T.sign_with(OTHER_KEY, "ES384", JWT_TYPE, claims))
    # the kid of the client, the key of another
    forged = OTHER_KEY.with_key_id("client-key")

    assert_equal not_signed, refused(T.sign_with(forged, "ES384", JWT_TYPE, claims))
    # a key of another type than the one of the client
    assert_equal not_signed, refused(T.sign(T.shared_key, JWT_TYPE, claims))
    assert_equal 0, transmitter.token_requests
  end

  def test_private_key_jwt_refuses_wrong_issuer_subject_audience_expiry_and_a_replay
    transmitter.require_private_key_jwt(CLIENT_KEY)
    identity = "iss and sub of the client assertion must be the client id"

    assert_equal identity, refused(signed(iss: "another"))
    assert_equal identity, refused(signed(sub: "another"))
    audience = "aud of the client assertion must be the token endpoint or the issuer"

    assert_equal audience, refused(signed(aud: "https://other.example/token"))
    assert_equal audience, refused(signed(aud: nil))
    expired = "The client assertion is expired"

    assert_equal expired, refused(signed(exp: Time.now.to_i - 1))
    assert_equal expired, refused(signed(exp: nil))
    replay = "The client assertion has no jti or was used before"

    assert_equal replay, refused(signed(jti: nil))
    once = signed

    assert_equal 200, token(once).status
    assert_equal replay, refused(once)
    assert_equal 1, transmitter.token_requests
    assert_equal 8, transmitter.client_authentication_failures.size
  end

  def test_private_key_jwt_issues_a_token_for_an_assertion_of_the_client
    transmitter.require_private_key_jwt(OTHER_KEY, CLIENT_KEY)
    response = token(signed)

    assert_equal 200, response.status
    assert_equal ACCESS_TOKEN, JSON.parse(response.body)["access_token"]
    # the issuer as audience, in a list, with client_id, and a key without kid in the header
    claims = assertion_claims(aud: [transmitter.issuer, "https://other.example"])
    no_kid = T.sign_with(CLIENT_KEY.key, "ES384", JWT_TYPE, claims)

    assert_equal 200, token(no_kid, client_id: CLIENT_ID).status
    # an RSA key of the client
    rsa = T.generate_key(2048, "rsa-client")
    transmitter.require_private_key_jwt(rsa)

    assert_equal 200, token(T.sign_with(rsa, "PS256", JWT_TYPE, assertion_claims)).status
    assert_empty transmitter.client_authentication_failures
    assert_equal 3, transmitter.token_requests
  end

  def test_another_grant_is_unsupported_once_the_client_is_authenticated
    transmitter.require_private_key_jwt(CLIENT_KEY)
    response = post(
      { "grant_type" => "password", "client_assertion_type" => JWT_BEARER, "client_assertion" => signed }
    )

    assert_equal 400, response.status
    assert_equal({ "error" => "unsupported_grant_type" }, JSON.parse(response.body))
    assert_equal 0, transmitter.token_requests
  end

  # -- an assertion of the platform -------------------------------------------------------------------

  def test_client_assertion_refuses_another_issuer_subject_key_audience_or_an_expired_one
    platform = T.generate_key(2048, "platform")
    transmitter.require_client_assertion(PLATFORM, WORKLOAD, platform)
    soon = Time.now.utc + 300
    identity = "iss and sub of the client assertion must be #{PLATFORM} and #{WORKLOAD}"
    wrong_issuer = transmitter.sign_client_assertion(platform, "https://other.example", WORKLOAD, soon)

    assert_equal identity, refused(wrong_issuer)
    wrong_subject = transmitter.sign_client_assertion(platform, PLATFORM, "system:serviceaccount:apps:other", soon)

    assert_equal identity, refused(wrong_subject)
    # private_key_jwt of the client is not what is asked for
    assert_equal identity, refused(T.sign(platform, JWT_TYPE, assertion_claims))
    wrong_key = transmitter.sign_client_assertion(T.shared_key, PLATFORM, WORKLOAD, soon)

    assert_equal "The client assertion is not signed with a key of #{PLATFORM}", refused(wrong_key)
    expired = transmitter.sign_client_assertion(platform, PLATFORM, WORKLOAD, Time.now.utc - 1)

    assert_equal "The client assertion is expired", refused(expired)
    elsewhere = T.sign(platform, JWT_TYPE, assertion_claims(iss: PLATFORM, sub: WORKLOAD, aud: "https://x"))

    assert_equal "aud of the client assertion must be the token endpoint or the issuer", refused(elsewhere)
    assert_equal "client_assertion_type and client_assertion are required",
                 refused(nil, client_id: CLIENT_ID, client_secret: CLIENT_SECRET)
    assert_equal 0, transmitter.token_requests
  end

  def test_client_assertion_is_accepted_again_until_it_expires_and_needs_no_client_id
    platform = T.generate_key(2048, "platform")
    transmitter.require_client_assertion(PLATFORM, WORKLOAD, platform)
    assertion = transmitter.sign_client_assertion(platform, PLATFORM, WORKLOAD, Time.now.utc + 3600)

    assert_equal 200, token(assertion).status
    assert_equal 200, token(assertion).status
    assert_equal 200, token(assertion, client_id: CLIENT_ID).status
    assert_equal "client_id is wrong", refused(assertion, client_id: "another")
    assert_equal 3, transmitter.token_requests
  end

  def test_require_client_secret_restores_the_default_and_reset_keeps_the_method
    transmitter.require_private_key_jwt(CLIENT_KEY)

    assert_equal 401, post(secret).status
    transmitter.reset

    assert_empty transmitter.client_authentication_failures
    assert_equal 401, post(secret).status
    transmitter.require_client_secret

    assert_equal 200, post(secret).status
    failures = transmitter.client_authentication_failures
    failures.clear # a snapshot

    assert_equal 1, transmitter.client_authentication_failures.size
  end
end
