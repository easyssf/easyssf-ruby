# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# Who is calling the transmitter, and what it may do there: a fixed bearer token and a JWT
# access token (RFC 9068). +tests/test_auth.py+ of the Python port, without the tokens that are
# bound to a certificate or a key, which this proof of concept refuses.
class TransmitterAuthTest < Minitest::Test
  include TransmitterSupport

  AS = "https://login.example/realms/demo"
  KEY = EasySsf::Testing.shared_key
  JWKS = { "keys" => [EasySsf::Testing.public_jwk(KEY)] }.freeze

  def request(token)
    headers = token.nil? || token.empty? ? {} : { "authorization" => "Bearer #{token}" }
    EndpointRequest.new(http_method: "GET", url: "#{ISSUER}/streams", headers: headers)
  end

  # An access token; a claim that is nil is left out.
  def access_token(typ: "at+jwt", key: KEY, **claims)
    now = Time.now.to_i
    payload = { "iss" => AS, "aud" => ISSUER, "sub" => "receiver-1", "client_id" => "receiver-1", "exp" => now + 300,
                "iat" => now, "scope" => "ssf.manage" }.merge(claims.transform_keys(&:to_s)).compact
    EasySsf::Testing.sign(key, typ, payload)
  end

  def authenticator(**)
    JwtAccessTokenAuthenticator.new(AS, JWKS, **)
  end

  # A Faraday::Connection that answers as the block says.
  def serving(&)
    Faraday.new { |builder| builder.adapter(:test, &) }
  end

  def json(document)
    [200, { "Content-Type" => "application/json" }, JSON.generate(document)]
  end

  # what must be refused

  def test_access_token_that_is_not_valid_is_refused
    now = Time.now.to_i

    {
      "no type" => access_token(typ: nil), # RFC 9068, section 2.1: the type is required
      "an ID token" => access_token(typ: "JWT"),
      "a SET" => access_token(typ: Signing::SECEVENT_JWT_TYPE),
      "no exp" => access_token(exp: nil), # section 2.2: exp is required
      "expired" => access_token(exp: now - 600),
      "not yet valid" => access_token(nbf: now + 600),
      "another issuer" => access_token(iss: "https://other.example"),
      "another audience" => access_token(aud: "https://other.example"),
      "no audience" => access_token(aud: nil),
      "no client" => access_token(client_id: nil),
      "of a user" => access_token(sub: "alice"),
      "bound to a certificate" => access_token(cnf: { "x5t#S256" => "abc" }),
      "bound to a key" => access_token(cnf: { "jkt" => "abc" }),
      # signed by somebody else under the kid
      "another key" => access_token(key: EasySsf::Testing.generate_key(2048, KEY.key_id)),
      "an unknown key" => access_token(key: EasySsf::Testing.generate_key(2048, "unknown"))
    }.each do |what, token|
      assert_raises(InvalidTokenError, what) { authenticator.authenticate(ISSUER, request(token)) }
    end
  end

  def test_token_signed_with_a_secret_or_not_at_all_is_refused
    b64 = ->(text) { [text].pack("m0").tr("+/", "-_").delete("=") }
    claims = JSON.generate({ "iss" => AS, "aud" => ISSUER, "client_id" => "r", "sub" => "r",
                             "exp" => Time.now.to_i + 300 })
    input = "#{b64.call(JSON.generate({ "alg" => "HS256", "typ" => "at+jwt" }))}.#{b64.call(claims)}"
    symmetric = "#{input}.#{b64.call(OpenSSL::HMAC.digest("SHA256", "s" * 32, input))}"

    assert_raises(InvalidTokenError) { authenticator.authenticate(ISSUER, request(symmetric)) }
    none = "#{b64.call(JSON.generate({ "alg" => "none", "typ" => "at+jwt" }))}.#{b64.call(claims)}."

    assert_raises(InvalidTokenError) { authenticator.authenticate(ISSUER, request(none)) }
  end

  def test_what_is_no_jwt_is_not_this_authenticators_to_judge
    assert_nil authenticator.authenticate(ISSUER, request(""))
    assert_nil authenticator.authenticate(ISSUER, request("an-opaque-token"))
    assert_nil authenticator.authenticate(ISSUER, request("a.b.c"))
  end

  def test_token_without_a_scope_of_the_profile_may_do_nothing
    # CAEP Interoperability Profile 1.0, section 2.7
    receiver = authenticator.authenticate(ISSUER, request(access_token(scope: "openid profile")))

    refute_nil receiver
    assert_nil receiver.access
  end

  def test_client_that_is_no_receiver_is_unknown_where_the_receivers_are_named
    named = authenticator(receivers: { "receiver-1" => "app" })

    assert_equal "app", named.authenticate(ISSUER, request(access_token)).name
    other = access_token(client_id: "somebody-else", sub: "somebody-else")

    assert_nil named.authenticate(ISSUER, request(other))
  end

  def test_issuer_of_an_authorization_server_urls_must_not_be_built_from_is_refused
    # RFC 8414, section 2: https, a host, neither query nor fragment
    ["http://login.example", "https://", "login.example", "https://login.example?x=1", "https://login.example#x",
     ""].each do |issuer|
      assert_raises(ArgumentError, issuer.inspect) { AuthorizationServerKeys.new(issuer, Faraday.new) }
    end
    assert_raises(ArgumentError) do
      AuthorizationServerKeys.new(AS, Faraday.new, jwks_uri: "http://login.example/jwks")
    end
  end

  def test_metadata_of_another_issuer_or_keys_without_tls_are_refused
    [
      { "issuer" => "https://other.example", "jwks_uri" => "#{AS}/jwks" }, # RFC 8414, section 3.3
      { "issuer" => AS, "jwks_uri" => "http://login.example/jwks" },
      { "issuer" => AS }
    ].each do |metadata|
      client = serving do |stub|
        stub.get("/.well-known/oauth-authorization-server/realms/demo") { json(metadata) }
        stub.get("/jwks") { json(JWKS) }
      end
      keys = AuthorizationServerKeys.new(AS, client)
      assert_raises(InvalidTokenError, metadata.inspect) do
        JwtAccessTokenAuthenticator.new(AS, keys).authenticate(ISSUER, request(access_token))
      end
    end
  end

  # what is accepted

  def test_access_follows_the_scopes_of_the_token
    [["ssf.manage", ReceiverAccess::MANAGE], ["ssf.read", ReceiverAccess::READ],
     ["openid ssf.read ssf.manage", ReceiverAccess::MANAGE],
     [["ssf.read"], ReceiverAccess::READ]].each do |scope, access|
      receiver = authenticator.authenticate(ISSUER, request(access_token(scope: scope)))

      assert_equal ["receiver-1", access], [receiver.name, receiver.access]
      assert access.allows?(ReceiverAccess::READ)
      assert_equal access.equal?(ReceiverAccess::MANAGE), access.allows?(ReceiverAccess::MANAGE)
    end
  end

  def test_keys_are_read_from_the_metadata_of_the_authorization_server_and_again_for_an_unknown_kid
    requests = []
    published = { "keys" => [EasySsf::Testing.public_jwk(KEY)] }
    client = serving do |stub|
      stub.get("/.well-known/oauth-authorization-server/realms/demo") do
        requests << "metadata"
        json({ "issuer" => AS, "jwks_uri" => "#{AS}/jwks" })
      end
      stub.get("/realms/demo/jwks") do
        requests << "keys"
        json(published)
      end
    end
    keys = AuthorizationServerKeys.new(AS, client)
    # RFC 8414, section 3: the well-known part goes between the host and the path of the issuer
    assert_equal "https://login.example/.well-known/oauth-authorization-server/realms/demo", keys.metadata_url
    jwt = JwtAccessTokenAuthenticator.new(AS, keys)

    refute_nil jwt.authenticate(ISSUER, request(access_token))
    refute_nil jwt.authenticate(ISSUER, request(access_token))
    assert_equal %w[metadata keys], requests, "metadata and keys, once"
    # a key the server did not have then: read again, but not with every token
    rotated = EasySsf::Testing.generate_key(2048, "rotated")
    published["keys"] << EasySsf::Testing.public_jwk(rotated)
    assert_raises(InvalidTokenError) { jwt.authenticate(ISSUER, request(access_token(key: rotated))) }
    assert_equal 2, requests.length, "the keys were fetched a moment ago"
  end

  def test_fixed_token_is_one_receiver_and_for_one_transmitter_where_it_says_so
    fixed = FixedTokenAuthenticator.new("app", "s3cr3t", access: ReceiverAccess::READ, issuer: ISSUER)
    receiver = fixed.authenticate(ISSUER, request("s3cr3t"))

    assert_equal ["app", ReceiverAccess::READ], [receiver.name, receiver.access]
    refute_nil fixed.authenticate(ISSUER, request("s3cr3t "))
    assert_nil fixed.authenticate(ISSUER, request("other"))
    assert_nil fixed.authenticate(ISSUER, request(""))
    # a token for one tenant is not a token for another
    assert_nil fixed.authenticate("https://idp.example/t2", request("s3cr3t"))
    refute_includes fixed.inspect, "s3cr3t"
    assert_raises(ArgumentError) { FixedTokenAuthenticator.new("app", " ") }
  end

  def test_several_authenticators_are_asked_in_order
    both = ReceiverAuthenticator.any_of(FixedTokenAuthenticator.new("app", "s3cr3t"), authenticator)

    assert_equal "app", both.authenticate(ISSUER, request("s3cr3t")).name
    assert_equal "receiver-1", both.authenticate(ISSUER, request(access_token)).name
    assert_raises(InvalidTokenError) { both.authenticate(ISSUER, request(access_token(exp: 1))) }
    # a refusal of one does not keep a later one from knowing the credentials
    reversed = ReceiverAuthenticator.any_of(authenticator(audience: "https://other.example"),
                                            JwtAccessTokenAuthenticator.new(AS, JWKS))

    assert_equal "receiver-1", reversed.authenticate(ISSUER, request(access_token)).name
  end

  def test_authorization_server_that_cannot_be_read_is_named_without_its_urls_and_without_foreign_text
    client = serving do |stub|
      stub.get("/.well-known/oauth-authorization-server/realms/demo") do
        json({ "issuer" => AS, "jwks_uri" => "#{AS}/jwks?key=s3cr3t" })
      end
      stub.get("/realms/demo/jwks") { |env| raise "could not call #{env.url}" }
    end
    failed = assert_raises(InvalidTokenError) { AuthorizationServerKeys.new(AS, client).call(false) }

    assert_equal "could not read the keys of the authorization server: RuntimeError", failed.message
    not_json = serving do |stub|
      stub.get("/.well-known/oauth-authorization-server/realms/demo") { [200, {}, "{s3cr3t"] }
    end
    failed = assert_raises(InvalidTokenError) { AuthorizationServerKeys.new(AS, not_json).call(false) }

    refute_includes failed.message, "s3cr3t"
    assert_includes failed.message, "no JSON object"
  end

  def test_issuer_and_urls_of_an_authorization_server_with_user_information_are_refused
    ["https://user:s3cr3t@login.example", "http://user@localhost:8080"].each do |issuer|
      refused = assert_raises(ArgumentError) do
        AuthorizationServerKeys.new(issuer, Faraday.new, insecure_urls: [issuer])
      end

      refute_includes refused.message, "s3cr3t"
    end
    refused = assert_raises(ArgumentError) do
      AuthorizationServerKeys.new(AS, Faraday.new, jwks_uri: "https://user:s3cr3t@login.example/jwks")
    end

    assert_includes refused.message, "user information"
  end

  def test_authorization_server_without_tls_is_called_only_where_it_is_named_for_development
    issuer = "http://localhost:8080/realms/demo"
    assert_raises(ArgumentError) { AuthorizationServerKeys.new("http://login.internal/realms/demo", Faraday.new) }
    client = serving do |stub|
      stub.get("/.well-known/oauth-authorization-server/realms/demo") do
        json({ "issuer" => issuer, "jwks_uri" => "#{issuer}/jwks" })
      end
      stub.get("/realms/demo/jwks") { json(JWKS) }
    end
    # the issuer is on a loopback address, the keys it names are not listed: refused
    assert_raises(InvalidTokenError) { AuthorizationServerKeys.new(issuer, client).call(false) }
    listed = AuthorizationServerKeys.new(issuer, client, insecure_urls: [issuer, "#{issuer}/jwks"])

    assert_equal 1, listed.call(false).length
  end
end
