# frozen_string_literal: true

require "stringio"
require "test_helper"
require "transmitter_support"

# Access tokens that are bound to their holder (RFC 8705, RFC 9449) and authorization servers
# that are asked about every token (RFC 7662). +tests/test_oauth2.py+ of the Python port, the
# tests of +NimbusSsfDpopProofVerifierTests+, +IntrospectionSsfReceiverAuthenticatorTests+ and
# the tests of bound tokens of +IssuerSsfReceiverAuthenticatorTests+ of the Java proof of
# concept.
#
# Changed: a proof of an Ed25519 key cannot be signed here, so the one that is refused names
# such a key and is signed with another; and the test of the ASGI application is one of the Rack
# application, where the server joins a header that came twice.
class TransmitterOAuth2Test < Minitest::Test
  include TransmitterSupport

  AS = "https://login.example/realms/demo"
  KEY = EasySsf::Testing.shared_key
  JWKS = { "keys" => [EasySsf::Testing.public_jwk(KEY)] }.freeze
  URL = "#{ISSUER}/streams".freeze
  HOLDER = OpenSSL::PKey::EC.generate("prime256v1")
  OTHER = OpenSSL::PKey::EC.generate("prime256v1")
  CERTIFICATE = "the certificate of the receiver, in DER".b.freeze
  INTROSPECTION = "https://login.example/realms/demo/introspect"

  def b64(data)
    [data].pack("m0").tr("+/", "-_").delete("=")
  end

  def sha256(data)
    b64(OpenSSL::Digest::SHA256.digest(data))
  end

  def jwk_of(key, private: false)
    JWT::JWK.new(key).export(include_private: private).transform_keys(&:to_s).except("kid")
  end

  def thumbprint(key)
    JWT::JWK::Thumbprint.new(JWT::JWK.new(key)).generate
  end

  # A DPoP proof (RFC 9449, section 4.2); a member that is nil is left out. +header+ and
  # +claims+ with a nil value remove the member.
  def proof(key = HOLDER, method: "GET", url: URL, token: nil, header: {}, clock: nil, **claims)
    now = (clock.nil? ? Time.now : clock.call).to_i
    payload = { "jti" => SecureRandom.hex(16), "htm" => method, "htu" => url, "iat" => now }
    payload["ath"] = sha256(token) unless token.nil?
    claims.each { |name, value| value.nil? ? payload.delete(name.to_s) : payload[name.to_s] = value }
    algorithm = key.is_a?(OpenSSL::PKey::RSA) ? "RS256" : "ES256"
    protected = { "typ" => "dpop+jwt", "jwk" => jwk_of(key) }
    header.each { |name, value| value.nil? ? protected.delete(name.to_s) : protected[name.to_s] = value }
    compact(protected.merge("alg" => protected["alg"] || algorithm), payload, key)
  end

  # A JWS in compact serialization, signed as the key is: whatever the header and the claims
  # say, which a library that signs JWTs would refuse for some of what is tested here.
  def compact(header, payload, key)
    input = "#{b64(JSON.generate(header))}.#{b64(JSON.generate(payload))}"
    signature = key.sign("SHA256", input)
    if key.is_a?(OpenSSL::PKey::EC)
      # a JWS has r and s side by side (RFC 7518, section 3.4), OpenSSL has them in DER
      signature = OpenSSL::ASN1.decode(signature).value.map { |part| part.value.to_s(2).rjust(32, "\0") }.join
    end
    "#{input}.#{b64(signature)}"
  end

  def access_token(**claims)
    now = Time.now.to_i
    payload = { "iss" => AS, "aud" => ISSUER, "sub" => "receiver-1", "client_id" => "receiver-1", "exp" => now + 300,
                "iat" => now, "scope" => "ssf.manage" }.merge(claims.transform_keys(&:to_s)).compact
    EasySsf::Testing.sign(KEY, "at+jwt", payload)
  end

  def request(token, scheme = "Bearer", dpop = nil, certificate: nil, url: URL)
    headers = { "authorization" => "#{scheme} #{token}" }
    headers["dpop"] = dpop unless dpop.nil?
    EndpointRequest.new(http_method: "GET", url: url, headers: headers, client_certificate: certificate)
  end

  def jwt(**)
    JwtAccessTokenAuthenticator.new(AS, JWKS, **)
  end

  def refused?(authenticator, call)
    authenticator.authenticate(ISSUER, call).nil?
  rescue InvalidTokenError
    true
  end

  def invalid(message, &)
    error = assert_raises(InvalidTokenError, &)

    assert_includes error.message, message
  end

  # An authorization server that answers what a test says, and remembers what it was asked.
  class Server
    attr_accessor :answer, :fault
    attr_reader :asked

    def initialize(**answer)
      @answer = { "active" => true, "iss" => AS, "aud" => TransmitterSupport::ISSUER, "sub" => "receiver-1",
                  "client_id" => "receiver-1", "scope" => "ssf.manage" }.merge(answer.transform_keys(&:to_s))
      @asked = []
      @fault = nil
    end

    def call(token)
      @asked << token
      raise @fault unless @fault.nil?

      @answer
    end

    def authenticator(**)
      EasySsf::Transmitting::IntrospectionAuthenticator.new(AS, { "receiver-1" => "acme" }, self,
                                                            logger: Logger.new(File::NULL), **)
    end
  end

  # -- the proof -----------------------------------------------------------------------------------

  def test_what_is_no_proof_is_refused
    verifier = DpopProofVerifier.new

    [
      "", "not a jwt", "a.b.c", "x" * 20_000,
      proof(header: { typ: "JWT" }), proof(header: { typ: nil }),
      proof(jti: nil), proof(jti: " "),
      proof(iat: nil), proof(iat: "now"), proof(iat: true),
      proof(htm: nil), proof(htu: nil)
    ].each do |candidate|
      assert_nil verifier.verify(candidate, "GET", URL), candidate[0, 40]
    end
    assert_nil verifier.verify(proof, "", URL)
    assert_nil verifier.verify(proof, "GET", "")
  end

  def test_proof_that_is_not_signed_with_the_key_it_names_is_refused
    verifier = DpopProofVerifier.new

    assert_nil verifier.verify(proof(HOLDER, header: { jwk: jwk_of(OTHER) }), "GET", URL)
    head, body, signature = proof.split(".")
    changed = b64(JSON.generate(EasySsf::Testing.claims_of("#{head}.#{body}.#{signature}").merge("htm" => "DELETE")))

    assert_nil verifier.verify("#{head}.#{changed}.#{signature}", "DELETE", URL)
  end

  def test_proof_without_a_public_asymmetric_key_is_refused
    verifier = DpopProofVerifier.new
    secret = SecureRandom.bytes(32)
    symmetric = JWT.encode(
      { "jti" => "1", "htm" => "GET", "htu" => URL, "iat" => Time.now.to_i }, secret, "HS256",
      { "typ" => "dpop+jwt", "jwk" => { "kty" => "oct", "k" => b64(secret) } }
    )
    edwards = { "kty" => "OKP", "crv" => "Ed25519", "x" => b64(SecureRandom.bytes(32)) }

    [
      symmetric,
      proof(header: { jwk: nil }),
      # the private key in the header: whoever sends that has given it away
      proof(header: { jwk: jwk_of(HOLDER, private: true) }),
      proof(OpenSSL::PKey::RSA.new(1024)),
      proof(header: { jwk: edwards, alg: "EdDSA" }),
      proof(header: { jwk: edwards })
    ].each do |candidate|
      assert_nil verifier.verify(candidate, "GET", URL)
    end
  end

  def test_proof_for_another_request_is_refused
    verifier = DpopProofVerifier.new

    assert_nil verifier.verify(proof(method: "POST"), "GET", URL)
    assert_nil verifier.verify(proof(method: "get"), "GET", URL)
    assert_nil verifier.verify(proof(url: "#{ISSUER}/status"), "GET", URL)
    assert_nil verifier.verify(proof(url: "https://other.example/t1/streams"), "GET", URL)
    assert_nil verifier.verify(proof(url: "/t1/streams"), "GET", URL)
    assert_nil verifier.verify(proof(url: "not a url"), "GET", URL)
  end

  def test_proof_that_is_too_old_or_from_the_future_is_refused
    clock = EasySsf::Testing::ManualClock.new
    verifier = DpopProofVerifier.new(clock: clock, max_age: 60)
    now = clock.call.to_i

    assert_nil verifier.verify(proof(iat: now - 61), "GET", URL)
    assert_nil verifier.verify(proof(iat: now + 61), "GET", URL)
    assert_nil verifier.verify(proof(iat: 10**30), "GET", URL)
    refute_nil verifier.verify(proof(iat: now - 59), "GET", URL)
    refute_nil verifier.verify(proof(iat: now + 59), "GET", URL)
    error = assert_raises(ArgumentError) { DpopProofVerifier.new(max_age: 0) }

    assert_includes error.message, "max_age"
  end

  def test_store_that_is_full_refuses_rather_than_forgets
    clock = EasySsf::Testing::ManualClock.new
    verifier = DpopProofVerifier.new(proofs: InMemoryDpopProofStore.new(clock: clock, max_proofs: 2), clock: clock)
    first = proof(clock: clock)

    refute_nil verifier.verify(first, "GET", URL)
    refute_nil verifier.verify(proof(clock: clock), "GET", URL)
    assert_nil verifier.verify(proof(clock: clock), "GET", URL)
    # and what it remembers is still refused
    assert_nil verifier.verify(first, "GET", URL)
    clock.advance(62)

    refute_nil verifier.verify(proof(clock: clock), "GET", URL)
    error = assert_raises(ArgumentError) { InMemoryDpopProofStore.new(max_proofs: 0) }

    assert_includes error.message, "max_proofs"
  end

  def test_proof_of_a_key_the_token_is_not_bound_to_is_not_remembered
    store = InMemoryDpopProofStore.new
    verifier = DpopProofVerifier.new(proofs: store)

    assert_nil verifier.verify(proof(OTHER), "GET", URL, key_thumbprint: thumbprint(HOLDER))
    assert_equal 0, store.length
    refute_nil verifier.verify(proof(HOLDER), "GET", URL, key_thumbprint: thumbprint(HOLDER))
    assert_equal 1, store.length
  end

  def test_proof_is_good_once
    clock = EasySsf::Testing::ManualClock.new
    store = InMemoryDpopProofStore.new(clock: clock)
    verifier = DpopProofVerifier.new(proofs: store, clock: clock)
    first = proof(clock: clock, jti: "one")

    refute_nil verifier.verify(first, "GET", URL)
    assert_nil verifier.verify(first, "GET", URL)
    # the same jti of another key is another proof
    refute_nil verifier.verify(proof(OTHER, clock: clock, jti: "one"), "GET", URL)
    assert_equal 2, store.length
    # remembered until it is too old to be accepted anyway, and no longer
    clock.advance(62)

    refute_nil verifier.verify(proof(clock: clock, jti: "two"), "GET", URL)
    assert_equal 1, store.length
  end

  def test_url_is_compared_as_it_is_normalized
    verifier = DpopProofVerifier.new
    target = "https://idp.example/t1/streams"

    ["HTTPS://IDP.EXAMPLE/t1/streams", "https://idp.example:443/t1/streams",
     "https://idp.example/t1/streams?stream_id=1#fragment"].each do |htu|
      refute_nil verifier.verify(proof(url: htu), "GET", target), htu
    end
    ["https://idp.example:8443/t1/streams", "http://idp.example/t1/streams",
     "https://idp.example/T1/streams"].each do |htu|
      assert_nil verifier.verify(proof(url: htu), "GET", target), htu
    end

    refute_nil verifier.verify(proof(url: "https://idp.example"), "GET", "https://idp.example/")
  end

  def test_proof_of_an_rsa_key_is_accepted_and_returned_with_its_key_and_claims
    verified = DpopProofVerifier.new.verify(proof(KEY.key, jti: "rsa"), "GET", URL)

    assert_equal jwk_of(KEY.key), verified.jwk
    assert_equal %w[rsa GET], [verified.claims["jti"], verified.claims["htm"]]
    assert_equal thumbprint(KEY.key), verified.key_thumbprint
  end

  # -- a token that is bound to a key --------------------------------------------------------------

  def test_token_bound_to_a_key_is_refused_where_nothing_verifies_its_proof
    token = access_token(cnf: { "jkt" => thumbprint(HOLDER) })

    # as a bearer token, and with a proof nobody looks at
    assert refused?(jwt, request(token))
    assert refused?(jwt, request(token, "DPoP", proof(token: token)))
    # a token that is bound to nothing is no token for the DPoP scheme (RFC 9449, section 7.1)
    assert refused?(jwt(dpop_proof_verifier: DpopProofVerifier.new), request(access_token, "DPoP", proof))
    invalid("not presented by its holder") { jwt.authenticate(ISSUER, request(token)) }
  end

  def test_token_bound_to_a_key_is_accepted_with_a_proof_of_that_key_for_that_token
    authenticator = jwt(dpop_proof_verifier: DpopProofVerifier.new)
    token = access_token(cnf: { "jkt" => thumbprint(HOLDER) })
    receiver = authenticator.authenticate(ISSUER, request(token, "DPoP", proof(token: token)))

    assert_equal ["receiver-1", ReceiverAccess::MANAGE], [receiver.name, receiver.access]
    # the scheme in any case (RFC 9110, section 11.1)
    refute_nil authenticator.authenticate(ISSUER, request(token, "dpop", proof(token: token)))
    [
      # as a bearer token: whoever stole it has no key
      request(token),
      request(token, "Bearer", proof(token: token)),
      # without a proof, with two, with one of another key, for another token, for none
      request(token, "DPoP"),
      request(token, "DPoP", "#{proof(token: token)}, #{proof(token: token)}"),
      request(token, "DPoP", proof(OTHER, token: token)),
      request(token, "DPoP", proof(token: access_token)),
      request(token, "DPoP", proof),
      # for another method or another endpoint
      request(token, "DPoP", proof(method: "POST", token: token)),
      request(token, "DPoP", proof(url: "#{ISSUER}/status", token: token))
    ].each_with_index do |call, index|
      assert refused?(authenticator, call), "request #{index}"
    end
    # a proof is good once
    again = proof(token: token)

    refute refused?(authenticator, request(token, "DPoP", again))
    assert refused?(authenticator, request(token, "DPoP", again))
  end

  def test_proof_is_for_the_url_without_its_query_and_with_the_escapes_of_its_path
    authenticator = jwt(dpop_proof_verifier: DpopProofVerifier.new, audience: ISSUER)
    token = access_token(cnf: { "jkt" => thumbprint(HOLDER) })
    called = "https://idp.example/tenants/a%2Fb/streams"
    call = request(token, "DPoP", proof(url: called, token: token), url: "#{called}?stream_id=1")

    refute_nil authenticator.authenticate(ISSUER, call)
    unescaped = request(token, "DPoP", proof(url: "https://idp.example/tenants/a/b/streams", token: token),
                        url: called)

    assert refused?(authenticator, unescaped)
  end

  def test_members_of_the_confirmation_that_are_no_method_are_left_aside_and_other_methods_refused
    authenticator = jwt(dpop_proof_verifier: DpopProofVerifier.new)
    accepted = lambda do |confirmation, scheme = "DPoP"|
      token = access_token(cnf: confirmation)
      !refused?(authenticator, request(token, scheme, proof(token: token), certificate: CERTIFICATE))
    end
    jkt = thumbprint(HOLDER)

    # Keycloak names what a jkt is for next to it
    assert accepted.call({ "jkt" => jkt, "kc-jkt-type" => "DPoP" })
    [
      # bound by a method that is not checked here, whatever else it names
      { "jkt" => jkt, "jwk" => jwk_of(HOLDER) },
      { "jkt" => jkt, "kid" => "1" },
      { "jku" => "https://keys.example", "kid" => "1" },
      { "osc" => {} },
      # by none that is known, by nothing, or by something that is no object
      { "kc-jkt-type" => "DPoP" },
      {},
      "jkt",
      [jkt],
      { "jkt" => 1 },
      { "jkt" => "" },
      { "jkt" => thumbprint(OTHER) }
    ].each do |confirmation|
      refute accepted.call(confirmation), confirmation.inspect
      refute accepted.call(confirmation, "Bearer"), confirmation.inspect
    end
  end

  # -- a token that is bound to a certificate ------------------------------------------------------

  def test_token_bound_to_a_certificate_is_accepted_from_whoever_presented_it_only
    authenticator = jwt(dpop_proof_verifier: DpopProofVerifier.new)
    token = access_token(cnf: { "x5t#S256" => sha256(CERTIFICATE) })

    refute_nil authenticator.authenticate(ISSUER, request(token, certificate: CERTIFICATE))
    [
      request(token),
      request(token, certificate: "".b),
      request(token, certificate: "another certificate".b),
      # the DPoP scheme is for a token that is bound to a key
      request(token, "DPoP", proof(token: token), certificate: CERTIFICATE)
    ].each_with_index do |call, index|
      assert refused?(authenticator, call), "request #{index}"
    end

    assert refused?(authenticator, request(access_token(cnf: { "x5t#S256" => 1 }), certificate: CERTIFICATE))
    # bound to both: both are checked
    both = access_token(cnf: { "x5t#S256" => sha256(CERTIFICATE), "jkt" => thumbprint(HOLDER) })

    refute refused?(authenticator, request(both, "DPoP", proof(token: both), certificate: CERTIFICATE))
    assert refused?(authenticator, request(both, "DPoP", proof(token: both)))
    assert refused?(authenticator, request(both, "Bearer", nil, certificate: CERTIFICATE))
  end

  def test_certificate_and_a_header_that_came_twice_reach_the_authenticator_of_a_rack_application
    seen = []
    remembering = Object.new
    remembering.define_singleton_method(:authenticate) do |_issuer, call|
      seen << call
      nil
    end
    certificate = OpenSSL::X509::Certificate.new
    certificate.public_key = HOLDER
    certificate.subject = certificate.issuer = OpenSSL::X509::Name.parse("/CN=receiver")
    certificate.not_before = Time.now - 60
    certificate.not_after = Time.now + 60
    certificate.sign(HOLDER, "SHA256")
    endpoints = Endpoints.new(new_fixture.transmitter, remembering, logger: quiet)
    call = lambda do |app, **env|
      status, = app.call({ "REQUEST_METHOD" => "GET", "rack.url_scheme" => "https", "HTTP_HOST" => "idp.example",
                           "SCRIPT_NAME" => "", "PATH_INFO" => "/t1/streams", "rack.input" => StringIO.new,
                           # a server joins a header that came twice (RFC 9110, section 5.3)
                           "HTTP_DPOP" => "one, two" }.merge(env))

      assert_equal 401, status
    end
    app = Transmitting.rack_app(endpoints)
    call.call(app, "puma.peercert" => certificate)
    call.call(app, "SSL_CLIENT_CERT" => certificate.to_pem)
    call.call(app, "SSL_CLIENT_CERT" => "")
    call.call(app, "SSL_CLIENT_CERT" => "no certificate")
    # a header of the request is nothing the server says
    call.call(app, "HTTP_SSL_CLIENT_CERT" => certificate.to_pem, "HTTP_X_FORWARDED_CLIENT_CERT" => certificate.to_pem)
    call.call(app)
    # unless the application says that a proxy it trusts sets it
    behind_a_proxy = Transmitting.rack_app(endpoints, client_certificate: ->(env) { env["HTTP_X_CLIENT_CERT"] })
    call.call(behind_a_proxy, "HTTP_X_CLIENT_CERT" => certificate.to_pem)

    assert_equal [certificate.to_der, certificate.to_der, nil, nil, nil, nil, certificate.to_der],
                 seen.map(&:client_certificate)
    # two proofs are told from one
    assert_equal "one, two", seen.first.header("dpop")
  end

  # -- whose token it is ---------------------------------------------------------------------------

  def test_token_a_user_got_for_the_client_is_refused_unless_that_is_allowed
    token = access_token(sub: "alice")
    invalid("not issued to the client itself") { jwt.authenticate(ISSUER, request(token)) }

    assert_equal "receiver-1", jwt(client_credentials_only: false).authenticate(ISSUER, request(token)).name
  end

  def test_token_that_shows_in_another_way_whose_it_is_is_refused_unless_that_way_is_set
    # Keycloak: the sub is the user of the service account
    token = access_token(sub: "f81d4fae", client_id: "Receiver-1",
                         preferred_username: "service-account-receiver-1")

    assert refused?(jwt, request(token))
    keycloak = { "preferred_username" => "service-account-{client_id:lowercase}" }

    assert_equal "Receiver-1", jwt(client_token_claims: keycloak).authenticate(ISSUER, request(token)).name
    assert OAuth2.of_the_client?({ "sub" => "a" }, "a")
    refute OAuth2.of_the_client?({ "sub" => "b" }, "a")
    refute OAuth2.of_the_client?({}, "a")
    refute OAuth2.of_the_client?({ "sub" => "a" }, "a", {})
  end

  def test_client_is_read_from_the_claims_authorization_servers_use
    by_azp = access_token(client_id: nil, azp: "receiver-1")

    assert_equal "receiver-1", jwt.authenticate(ISSUER, request(by_azp)).name
    # the first that names one
    assert_equal "b", OAuth2.client_id_of({ "client_id" => " ", "azp" => "b" })
    assert_equal "a", OAuth2.client_id_of({ "client_id" => "a", "azp" => "b" })
    assert_equal "c", OAuth2.client_id_of({ "cid" => "c" }, ["cid"])
    assert_nil OAuth2.client_id_of({ "client_id" => 1 })
    invalid("names no client") { jwt(client_id_claims: ["cid"]).authenticate(ISSUER, request(access_token)) }

    assert_equal %w[a b], OAuth2.scopes_of({ "scope" => " a  b " })
    assert_equal ["a"], OAuth2.scopes_of({ "scp" => ["a", 1] })
    assert_empty OAuth2.scopes_of({ "scope" => 1 })
    assert_same ReceiverAccess::READ, OAuth2.access_of({ "scp" => ["ssf.read"] })
  end

  # -- introspection -------------------------------------------------------------------------------

  def test_token_the_authorization_server_does_not_know_or_that_is_not_active_is_refused
    [{ "active" => false }, { "active" => "true" }, { "active" => 1 }, {}].each do |answer|
      server = Server.new
      server.answer = answer
      invalid("not active") { server.authenticator.authenticate(ISSUER, request("opaque")) }
    end
    server = Server.new
    server.answer = ["active"]

    assert refused?(server.authenticator, request("opaque"))
  end

  def test_token_is_refused_when_the_authorization_server_does_not_answer
    server = Server.new
    server.fault = RuntimeError.new("could not reach https://login.example/introspect?token=secret")
    log = StringIO.new

    assert refused?(server.authenticator(logger: Logger.new(log)), request("opaque"))
    # by its class: what an introspector raises may quote the URL it called
    refute_includes log.string, "secret"
    assert_includes log.string, "RuntimeError"
  end

  def test_expired_and_not_yet_valid_tokens_are_refused_whatever_active_says
    clock = EasySsf::Testing::ManualClock.new
    now = clock.call.to_i

    [{ exp: now }, { exp: now - 1 }, { exp: "later" }, { nbf: now + 1 }, { nbf: "sooner" }].each do |answer|
      assert refused?(Server.new(**answer).authenticator(clock: clock), request("opaque")), "#{answer} is refused"
    end

    refute refused?(Server.new(exp: now + 1, nbf: now).authenticator(clock: clock), request("opaque"))
  end

  def test_token_that_is_not_for_the_transmitter_is_refused
    [{ aud: "https://other.example" }, { aud: nil }, { aud: [] }].each do |answer|
      invalid("another audience") { Server.new(**answer).authenticator.authenticate(ISSUER, request("opaque")) }
    end
    api = Server.new(aud: ["https://api.example", "other"]).authenticator(audience: "https://api.example")

    refute_nil api.authenticate(ISSUER, request("opaque"))
  end

  def test_token_of_a_client_that_is_no_receiver_is_refused
    assert_nil Server.new(client_id: "somebody").authenticator.authenticate(ISSUER, request("opaque"))
    assert_nil Server.new(client_id: nil).authenticator.authenticate(ISSUER, request("opaque"))
    by_azp = Server.new(client_id: nil, azp: "receiver-1").authenticator

    refute_nil by_azp.authenticate(ISSUER, request("opaque"))
  end

  def test_token_a_user_got_for_the_client_is_refused_by_introspection_unless_that_is_allowed
    server = Server.new(sub: "alice")

    assert refused?(server.authenticator, request("opaque"))
    refute refused?(server.authenticator(client_credentials_only: false), request("opaque"))
  end

  def test_response_of_another_issuer_is_refused
    assert refused?(Server.new(iss: "https://other.example").authenticator, request("opaque"))
    # a response that names none is one of the server that was asked
    refute refused?(Server.new(iss: nil).authenticator, request("opaque"))
  end

  def test_jwt_of_another_issuer_is_not_shown_to_the_authorization_server
    server = Server.new
    foreign = access_token(iss: "https://other.example")

    assert_nil server.authenticator.authenticate(ISSUER, request(foreign))
    assert_empty server.asked
    own = access_token

    refute_nil server.authenticator.authenticate(ISSUER, request(own))
    # and a token that says nothing is shown, as is a request without one not
    refute_nil server.authenticator.authenticate(ISSUER, request("opaque"))
    assert_nil server.authenticator.authenticate(ISSUER, EndpointRequest.new(http_method: "GET", url: URL))
    assert_nil server.authenticator.authenticate(ISSUER, request("x" * 20_000))
    assert_equal [own, "opaque"], server.asked
  end

  def test_token_bound_to_a_key_is_refused_as_a_bearer_token_by_introspection
    server = Server.new(cnf: { "jkt" => thumbprint(HOLDER) })

    assert refused?(server.authenticator, request("opaque"))
    assert refused?(server.authenticator, request("opaque", "DPoP", proof(token: "opaque")))
    bound = server.authenticator(dpop_proof_verifier: DpopProofVerifier.new)

    assert refused?(bound, request("opaque"))
    refute refused?(bound, request("opaque", "DPoP", proof(token: "opaque")))
    certificate = Server.new(cnf: { "x5t#S256" => sha256(CERTIFICATE) }).authenticator

    assert refused?(certificate, request("opaque"))
    refute refused?(certificate, request("opaque", certificate: CERTIFICATE))
  end

  def test_opaque_token_of_a_receiver_is_accepted_under_the_name_of_the_receiver
    receiver = Server.new.authenticator.authenticate(ISSUER, request("opaque"))

    assert_equal ["acme", ReceiverAccess::MANAGE], [receiver.name, receiver.access]
    reader = Server.new(scope: "ssf.read openid").authenticator.authenticate(ISSUER, request("opaque"))

    assert_same ReceiverAccess::READ, reader.access
    nobody = Server.new(scope: "openid").authenticator.authenticate(ISSUER, request("opaque"))

    assert_nil nobody.access
    # next to a fixed token: the one that knows the credentials answers
    both = ReceiverAuthenticator.any_of(Server.new(active: false).authenticator,
                                        FixedTokenAuthenticator.new("fixed", "opaque"))

    assert_equal "fixed", both.authenticate(ISSUER, request("opaque")).name
  end

  def test_every_request_asks_unless_answers_are_kept
    server = Server.new
    authenticator = server.authenticator

    3.times { refute_nil authenticator.authenticate(ISSUER, request("opaque")) }

    assert_equal 3, server.asked.length
    error = assert_raises(ArgumentError) { server.authenticator(cache_duration: -1) }

    assert_includes error.message, "cache_duration"
    error = assert_raises(ArgumentError) { IntrospectionAuthenticator.new(" ", {}, server) }

    assert_includes error.message, "issuer"
  end

  def test_kept_answer_is_used_for_its_time_and_not_beyond_the_expiry_of_the_token
    clock = EasySsf::Testing::ManualClock.new
    server = Server.new(exp: clock.call.to_i + 90)
    authenticator = server.authenticator(cache_duration: 60, clock: clock)

    3.times { refute_nil authenticator.authenticate(ISSUER, request("opaque")) }

    assert_equal 1, server.asked.length
    # another token is another answer
    refute_nil authenticator.authenticate(ISSUER, request("other"))
    assert_equal 2, server.asked.length
    clock.advance(61)

    refute_nil authenticator.authenticate(ISSUER, request("opaque"))
    assert_equal 3, server.asked.length
    # kept for 60 seconds, but the token expires in 29: asked again then, and refused
    clock.advance(30)

    assert refused?(authenticator, request("opaque"))
    assert_equal 4, server.asked.length
    # the token itself is not what an answer is kept under
    refute(authenticator.instance_variable_get(:@cache).keys.any? { |key| key.include?("opaque") })
  end

  def test_refusal_is_not_kept
    server = Server.new(active: false)
    authenticator = server.authenticator(cache_duration: 300)

    assert refused?(authenticator, request("opaque"))
    server.answer["active"] = true

    refute refused?(authenticator, request("opaque"))
    assert_equal 2, server.asked.length
  end

  # -- the call to the introspection endpoint ------------------------------------------------------

  # A Faraday::Connection that gives the answers one after another and remembers the requests;
  # an answer that is an exception is raised.
  def introspection_client(answers, seen)
    Faraday.new do |builder|
      builder.adapter(:test) do |stubs|
        stubs.post(INTROSPECTION) do |env|
          seen << env
          answer = answers.shift
          raise answer if answer.is_a?(Exception)

          answer
        end
      end
    end
  end

  def json(status, document)
    [status, { "Content-Type" => "application/json" }, JSON.generate(document)]
  end

  def headers_of(env)
    env.request_headers.to_h.transform_keys(&:downcase)
  end

  def form_of(env)
    URI.decode_www_form(env.request_body).to_h
  end

  def test_fault_of_the_introspection_endpoint_is_no_answer
    seen = []
    answers = [
      json(500, { "error" => "server_error", "error_description" => "token=secret" }),
      [302, { "Location" => "https://other.example/introspect" }, ""],
      [200, {}, "<html>token=secret</html>"],
      json(200, ["active"]),
      Faraday::ConnectionFailed.new("could not reach https://login.example/introspect?token=secret")
    ]
    introspector = HttpTokenIntrospector.new(introspection_client(answers, seen), "#{INTROSPECTION}?key=secret",
                                             "transmitter", "s3cret")
    ["status 500", "status 302", "JSON object", "JSON object", "Faraday::ConnectionFailed"].each do |expected|
      fault = assert_raises(IntrospectionError) { introspector.call("opaque") }

      assert_includes fault.message, expected
      refute_includes fault.message, "secret"
      refute_includes fault.message, "s3cret"
      assert_includes fault.message, "https://login.example/realms/demo/introspect"
    end
    refute_includes introspector.inspect, "s3cret"
    refute_includes introspector.inspect, "key=secret"
    # a redirect is not followed
    assert_equal 5, seen.length
  end

  def test_endpoint_without_tls_or_with_user_information_and_a_client_without_a_secret_are_refused
    client = Faraday.new
    ["http://login.example/introspect", "login.example/introspect", "ftp://login.example/i"].each do |uri|
      error = assert_raises(ArgumentError) { HttpTokenIntrospector.new(client, uri, "transmitter", "s3cret") }

      assert_includes error.message, "https URL"
    end
    error = assert_raises(ArgumentError) do
      HttpTokenIntrospector.new(client, "https://user:pw@login.example/introspect", "transmitter", "s3cret")
    end

    assert_includes error.message, "user information"
    [["", "s3cret"], ["transmitter", " "]].each do |client_id, secret|
      error = assert_raises(ArgumentError) { HttpTokenIntrospector.new(client, INTROSPECTION, client_id, secret) }

      assert_includes error.message, "must not be empty"
    end
    local = "http://localhost:8080/introspect"

    refute_nil HttpTokenIntrospector.new(client, local, "transmitter", "s3cret", insecure_urls: [local])
  end

  def test_client_assertion_needs_a_secret_that_is_long_enough_and_an_audience
    way = ClientAuthentication::CLIENT_SECRET_JWT
    client = Faraday.new
    error = assert_raises(ArgumentError) do
      HttpTokenIntrospector.new(client, INTROSPECTION, "transmitter", "x" * 32, authentication: way)
    end

    assert_includes error.message, "audience"
    error = assert_raises(ArgumentError) do
      HttpTokenIntrospector.new(client, INTROSPECTION, "transmitter", "x" * 31, authentication: way, audience: AS)
    end

    assert_includes error.message, "32 bytes"
    assert_same ClientAuthentication::CLIENT_SECRET_POST, ClientAuthentication.named("Client_Secret_Post")
    assert_nil ClientAuthentication.named("private_key_jwt")
  end

  def test_client_authenticates_with_its_secret_in_the_header_by_default_and_in_the_form_where_that_is_its_way
    seen = []
    client = introspection_client(Array.new(2) { json(200, { "active" => true }) }, seen)
    basic = HttpTokenIntrospector.new(client, INTROSPECTION, "trans mitter", "s3:cr et")

    assert_equal({ "active" => true }, basic.call("opa que+token"))
    HttpTokenIntrospector.new(client, INTROSPECTION, "transmitter", "s3cret",
                              authentication: ClientAuthentication::CLIENT_SECRET_POST).call("opaque")
    first, second = seen

    assert_equal [:post, INTROSPECTION], [first.method, first.url.to_s]
    assert_equal "application/x-www-form-urlencoded", headers_of(first)["content-type"]
    # RFC 6749, section 2.3.1: both are form-encoded before they are joined
    assert_equal "trans+mitter:s3%3Acr+et", headers_of(first)["authorization"].delete_prefix("Basic ").unpack1("m")
    assert_equal({ "token" => "opa que+token", "token_type_hint" => "access_token" }, form_of(first))
    refute headers_of(second).key?("authorization")
    assert_equal({ "token" => "opaque", "token_type_hint" => "access_token", "client_id" => "transmitter",
                   "client_secret" => "s3cret" }, form_of(second))
  end

  def test_client_authenticates_with_an_assertion_signed_with_its_secret_where_that_is_its_way
    seen = []
    clock = EasySsf::Testing::ManualClock.new
    secret = "0123456789abcdef0123456789abcdef"
    introspector = HttpTokenIntrospector.new(
      introspection_client([json(200, { "active" => false })], seen), INTROSPECTION, "transmitter", secret,
      authentication: ClientAuthentication::CLIENT_SECRET_JWT, audience: AS, clock: clock
    )

    assert_equal({ "active" => false }, introspector.call("opaque"))
    form = form_of(seen.first)

    refute headers_of(seen.first).key?("authorization")
    refute form.key?("client_secret")
    assert_equal "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form["client_assertion_type"]
    JWT::EncodedToken.new(form["client_assertion"]).verify_signature!(algorithm: "HS256", key: secret)
    claims = EasySsf::Testing.claims_of(form["client_assertion"])
    now = clock.call.to_i

    assert_equal ["transmitter", "transmitter", AS], claims.values_at("iss", "sub", "aud")
    refute_nil claims["jti"]
    assert_equal [now, now + 60], claims.values_at("iat", "exp")
    # the secret itself is not sent
    refute_includes seen.first.request_body, secret
  end
end
