# frozen_string_literal: true

require "test_helper"

# The login without a provider: the authorization request, the callback and the validation of
# the ID token, with ID tokens signed by the key of the +TestTransmitter+.
class OidcTest < Minitest::Test
  include Support

  Oidc = OidcClient::Oidc

  def setup
    @transmitter = EasySsf::Testing::TestTransmitter.new
    @provider = Provider.new(@transmitter)
    @oidc = Oidc.new(issuer: @transmitter.issuer, client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
                     redirect_uri: "#{BASE_URL}/login/oauth2/code/keycloak", http_client: @provider.client)
  end

  def claims(**changes)
    @provider.id_token_claims(sub: "alice", sid: "s1", nonce: "n-1").merge(changes.transform_keys(&:to_s))
  end

  def rejected(id_token, nonce = "n-1")
    assert_raises(Oidc::LoginError) { @oidc.verify_id_token(id_token, nonce) }.message
  end

  # -- the authorization request -----------------------------------------------------------------------

  def test_start_login_asks_for_a_code_with_state_nonce_and_pkce
    url, login = @oidc.start_login
    uri = URI(url)
    query = URI.decode_www_form(uri.query).to_h

    assert_equal "#{@transmitter.issuer}/oidc/auth", url.split("?").first
    assert_equal "code", query["response_type"]
    assert_equal CLIENT_ID, query["client_id"]
    assert_equal "#{BASE_URL}/login/oauth2/code/keycloak", query["redirect_uri"]
    assert_equal "openid profile email", query["scope"]
    assert_equal login.state, query["state"]
    assert_equal login.nonce, query["nonce"]
    assert_equal "S256", query["code_challenge_method"]
    assert_equal Oidc.code_challenge(login.verifier), query["code_challenge"]
    refute_includes url, login.verifier, "the verifier stays in the session"
    refute_includes url, CLIENT_SECRET
  end

  def test_every_login_has_its_own_state_nonce_and_verifier
    logins = Array.new(20) { @oidc.start_login.last }

    %i[state nonce verifier].each do |member|
      values = logins.map(&member)

      assert_equal 20, values.uniq.size, member
      assert(values.all? { |value| value.match?(/\A[A-Za-z0-9_-]{22,}\z/) }, "#{member} is 128 bits or more")
    end
    # RFC 7636, section 4.1: 43 to 128 characters
    assert(logins.all? { |login| (43..128).cover?(login.verifier.length) })
  end

  def test_code_challenge_is_the_s256_of_the_verifier
    # the example of RFC 7636, appendix B
    assert_equal "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                 Oidc.code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
  end

  def test_provider_that_cannot_be_reached_fails_the_login_as_provider_error
    down = EasySsf::Testing.client_for { |_request| raise Faraday::ConnectionFailed, "connection refused" }
    oidc = Oidc.new(issuer: @transmitter.issuer, client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
                    redirect_uri: "#{BASE_URL}/cb", http_client: down)

    error = assert_raises(Oidc::ProviderError) { oidc.start_login }
    assert_includes error.message, "could not discover the OpenID Provider"
  end

  def test_provider_with_another_issuer_is_rejected
    oidc = Oidc.new(issuer: "#{@transmitter.issuer}/", client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
                    redirect_uri: "#{BASE_URL}/cb", http_client: @provider.client)

    assert_includes assert_raises(Oidc::ProviderError) { oidc.start_login }.message, "calls itself"
  end

  # -- the callback --------------------------------------------------------------------------------------

  def test_finish_login_exchanges_the_code_and_returns_the_user
    url, login = @oidc.start_login
    user = @oidc.finish_login(login, @provider.authorize(url, sub: "alice", sid: "s1"))

    assert_equal [@transmitter.issuer, "alice", "s1", "alice", "alice@example.com"],
                 [user.issuer, user.subject, user.sid, user.username, user.email]
    assert_equal "s1", user.claims["sid"]
    assert_equal user.claims, EasySsf::Testing.claims_of(user.id_token)
    refute_includes user.inspect, user.id_token
  end

  def test_finish_login_rejects_a_callback_with_the_wrong_state
    url, login = @oidc.start_login
    params = @provider.authorize(url, sub: "alice", sid: "s1")

    ["other", "", nil, login.state.upcase, ["a"]].each do |state|
      error = assert_raises(Oidc::LoginError) { @oidc.finish_login(login, params.merge("state" => state)) }

      assert_equal "the state of the callback is not the one of the login", error.message
    end
    assert_equal 0, @provider.token_requests, "the code is not exchanged"
  end

  def test_finish_login_rejects_a_callback_without_a_login_an_error_or_no_code
    url, login = @oidc.start_login
    params = @provider.authorize(url, sub: "alice", sid: "s1")

    assert_equal "no login in progress", assert_raises(Oidc::LoginError) { @oidc.finish_login(nil, params) }.message
    denied = { "error" => "access_denied", "error_description" => "the user said no", "state" => login.state }

    assert_equal "the provider answered access_denied: the user said no",
                 assert_raises(Oidc::LoginError) { @oidc.finish_login(login, denied) }.message
    assert_equal "the callback has no code",
                 assert_raises(Oidc::LoginError) { @oidc.finish_login(login, { "state" => login.state }) }.message
    assert_equal 0, @provider.token_requests
  end

  def test_finish_login_rejects_a_code_the_provider_does_not_accept
    url, login = @oidc.start_login
    params = @provider.authorize(url, sub: "alice", sid: "s1")
    # the verifier of another login does not fit the challenge
    other = OidcClient::LoginState.new(state: login.state, nonce: login.nonce, verifier: "another-verifier")
    error = assert_raises(Oidc::LoginError) { @oidc.finish_login(other, params) }

    assert_includes error.message, "the token endpoint answered with status 400"
  end

  # -- the ID token --------------------------------------------------------------------------------------

  def test_valid_id_token_is_accepted
    verified = @oidc.verify_id_token(@provider.id_token(claims), "n-1")

    assert_equal "alice", verified["sub"]
    assert_equal "s1", verified["sid"]
    # the client among several audiences
    assert_equal "alice", @oidc.verify_id_token(@provider.id_token(claims(aud: ["other", CLIENT_ID])), "n-1")["sub"]
  end

  def test_rejects_id_token_with_another_nonce
    assert_equal "the nonce of the ID token is not the one of the login", rejected(@provider.id_token(claims), "n-2")
    without = claims.except("nonce")

    assert_equal "the nonce of the ID token is not the one of the login", rejected(@provider.id_token(without))
  end

  def test_rejects_id_token_of_another_issuer
    assert_equal "the ID token was not issued by the provider",
                 rejected(@provider.id_token(claims(iss: "https://evil.example/realms/test")))
  end

  def test_rejects_id_token_for_another_client
    assert_equal "the ID token is not for this client", rejected(@provider.id_token(claims(aud: "other-client")))
    assert_equal "the ID token is not for this client",
                 rejected(@provider.id_token(claims(aud: ["other", CLIENT_ID], azp: "other")))
  end

  def test_rejects_expired_id_token
    assert_equal "the ID token expired", rejected(@provider.id_token(claims(exp: Time.now.to_i - 61)))
    # within the clock skew
    assert_equal "alice", @oidc.verify_id_token(@provider.id_token(claims(exp: Time.now.to_i - 30)), "n-1")["sub"]
    assert_includes rejected(@provider.id_token(claims.except("exp"))), "could not be verified"
  end

  def test_rejects_id_token_signed_with_another_key
    # the kid of the provider's key, but not its key
    forged = EasySsf::Testing.generate_key(2048, @transmitter.key.key_id)

    assert_includes rejected(EasySsf::Testing.sign(forged, "JWT", claims)), "could not be verified"
    unknown = EasySsf::Testing.generate_key(2048, "unknown-key")

    assert_includes rejected(EasySsf::Testing.sign(unknown, "JWT", claims)), "could not be verified"
  end

  def test_rejects_id_token_that_is_not_signed
    assert_includes rejected(EasySsf::Testing.unsigned(claims, "JWT")), "could not be verified"
    assert_includes rejected("not-a-jwt"), "could not be verified"
    # HS256 with the public key as the secret, the algorithm confusion
    encode = ->(data) { [data].pack("m0").tr("+/", "-_").delete("=") }
    header = { "alg" => "HS256", "typ" => "JWT", "kid" => @transmitter.key.key_id }
    input = "#{encode.call(JSON.generate(header))}.#{encode.call(JSON.generate(claims))}"
    mac = OpenSSL::HMAC.digest("SHA256", @transmitter.key.key.public_key.to_pem, input)

    assert_includes rejected("#{input}.#{encode.call(mac)}"), "could not be verified"
  end

  def test_keys_are_fetched_again_for_a_key_the_set_lacks
    @oidc.verify_id_token(@provider.id_token(claims), "n-1")
    rotated = EasySsf::Testing.generate_key(2048, "rotated-key")
    @transmitter.publish_jwks(rotated)

    assert_equal "alice", @oidc.verify_id_token(EasySsf::Testing.sign(rotated, "JWT", claims), "n-1")["sub"]
  end

  def test_keys_that_do_not_sign_are_left_out_of_the_set
    # as Keycloak publishes them: certificates along with the key, and the key tokens for it are
    # encrypted with; and a key type the jwt gem does not import
    signing = @transmitter.key.public_jwk.merge("alg" => "RS256", "x5t" => "thumbprint", "x5c" => ["certificate"])
    encryption = EasySsf::Testing.generate_key(2048, "enc-key").public_jwk.merge("use" => "enc", "alg" => "RSA-OAEP")
    @transmitter.publish_jwks(encryption, { "kty" => "OKP", "crv" => "Ed25519", "kid" => "ed", "x" => "AA" }, signing)

    assert_equal "alice", @oidc.verify_id_token(@provider.id_token(claims), "n-1")["sub"]
    encrypting = EasySsf::Testing.generate_key(2048, "enc-key")

    assert_includes rejected(EasySsf::Testing.sign(encrypting, "JWT", claims)), "could not be verified"
  end

  # -- the logout ----------------------------------------------------------------------------------------

  def test_logout_url_is_the_end_session_endpoint_with_the_id_token
    url = @oidc.logout_url(user(@transmitter.issuer, "alice", "s1"), "#{BASE_URL}/")
    query = URI.decode_www_form(URI(url).query).to_h

    assert_equal "#{@transmitter.issuer}/oidc/logout", url.split("?").first
    assert_equal({ "id_token_hint" => "id-token-of-alice", "post_logout_redirect_uri" => "#{BASE_URL}/",
                   "client_id" => CLIENT_ID }, query)
  end
end
