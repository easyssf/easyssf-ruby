# frozen_string_literal: true

require "bundler/setup"
require "minitest/autorun"
require "json"
require "logger"
require "uri"
require "rack/test"
require "rack/lint"
require "easy_ssf/testing"
require "oidc_client"

# What the tests share: the application against the in-process +TestTransmitter+ of
# +easyssf-test+, which plays Keycloak as the SSF transmitter, and an OpenID Provider on top of
# it for the login.
module Support
  Subjects = EasySsf::Subjects
  CLIENT_ID = "example-oidc-client"
  CLIENT_SECRET = "s3cr3t"
  PUSH_SECRET = "Bearer push-s3cr3t"
  PUSH_HEADERS = { "HTTP_AUTHORIZATION" => PUSH_SECRET, "CONTENT_TYPE" => "application/secevent+jwt" }.freeze
  BASE_URL = "http://example.org" # the host rack-test requests

  # An OpenID Provider for the login, as far as the application calls one: the discovery
  # document and the JWK Set are documents of the TestTransmitter, the token endpoint is the
  # interceptor of its in-process client. #authorize is the login page: it answers an
  # authorization URL as Keycloak does after the user logged in.
  class Provider
    attr_reader :transmitter, :client, :token_requests

    def initialize(transmitter)
      @transmitter = transmitter
      @logins = {}
      @token_requests = 0
      issuer = transmitter.issuer
      transmitter.publish_document(
        "#{URI(issuer).path}/.well-known/openid-configuration",
        JSON.generate({ "issuer" => issuer, "authorization_endpoint" => "#{issuer}/oidc/auth",
                        "token_endpoint" => "#{issuer}/oidc/token", "jwks_uri" => transmitter.jwks_url,
                        "end_session_endpoint" => "#{issuer}/oidc/logout" })
      )
      @client = EasySsf::Testing.client_for(transmitter) do |request|
        token_response(request) if request.url.to_s == "#{issuer}/oidc/token"
      end
    end

    # The user logs in at the authorization URL: returns the query of the redirect back to the
    # application, with the code and the state.
    def authorize(authorization_url, sub:, sid:)
      query = URI.decode_www_form(URI(authorization_url).query).to_h
      code = "code-#{@logins.size + 1}"
      @logins[code] = { query: query, sub: sub, sid: sid }
      { "code" => code, "state" => query.fetch("state") }
    end

    # The claims of the ID token of a login.
    def id_token_claims(sub:, sid:, nonce:)
      { "iss" => @transmitter.issuer, "aud" => CLIENT_ID, "azp" => CLIENT_ID, "sub" => sub, "sid" => sid,
        "preferred_username" => sub, "email" => "#{sub}@example.com", "nonce" => nonce, "iat" => Time.now.to_i,
        "exp" => Time.now.to_i + 300 }
    end

    def id_token(claims)
      EasySsf::Testing.sign(@transmitter.key, "JWT", claims)
    end

    private

    # The token endpoint: the code once, for the client that authenticates, with the PKCE
    # verifier of the challenge.
    def token_response(request)
      @token_requests += 1
      form = URI.decode_www_form(request.body).to_h
      login = @logins.delete(form["code"])
      basic = "Basic #{["#{CLIENT_ID}:#{CLIENT_SECRET}"].pack("m0")}"
      valid = !login.nil? && request.header("authorization") == basic && form["grant_type"] == "authorization_code" &&
              form["redirect_uri"] == login[:query]["redirect_uri"] &&
              OidcClient::Oidc.code_challenge(form["code_verifier"].to_s) == login[:query]["code_challenge"]
      return EasySsf::Testing::Response.json(400, { "error" => "invalid_grant" }) unless valid

      claims = id_token_claims(sub: login[:sub], sid: login[:sid], nonce: login[:query]["nonce"])
      EasySsf::Testing::Response.json(200, { "id_token" => id_token(claims), "token_type" => "Bearer",
                                             "access_token" => "not-used" })
    end
  end

  def quiet
    Logger.new(File::NULL)
  end

  def app_config(issuer)
    OidcClient::Config.new(issuer: issuer, client_id: CLIENT_ID, client_secret: CLIENT_SECRET, base_url: BASE_URL,
                           push_url: "#{BASE_URL}/ssf/push")
  end

  # The receiver configuration of a test: the transmitter and the audience of its SETs are
  # known, no stream is registered.
  def receiver_config(transmitter)
    EasySsf::ReceiverConfig.from_hash(
      { "transmitter-issuer" => transmitter.issuer, "expected-audience" => EasySsf::Testing::AUDIENCE,
        "push" => { "expected-auth-header" => PUSH_SECRET },
        "revocation" => { "user-event-types" => ["CaepCredentialChange"] } }
    )
  end

  # The application against the provider, as OidcClient.build assembles it.
  def build_application(provider)
    transmitter = provider.transmitter
    OidcClient.build(app_config(transmitter.issuer), receiver_config: receiver_config(transmitter),
                                                     http_client: provider.client, logger: quiet)
  end

  # A user as the login leaves it in a session, with the claims of an ID token.
  def user(issuer, sub, sid)
    claims = { "iss" => issuer, "sub" => sub, "sid" => sid, "preferred_username" => sub }
    OidcClient::LoggedInUser.new(issuer: issuer, subject: sub, sid: sid, username: sub, email: nil,
                                 id_token: "id-token-of-#{sub}", claims: claims)
  end

  # A session of a user who logged in a minute ago.
  def logged_in(sessions, issuer, sub, sid)
    sessions.log_in(sessions.start, user(issuer, sub, sid), at: Time.now.utc - 60)
  end

  # The +sub_id+ of an event about the session +sid+ of the user +sub+.
  def session_of(issuer, sub, sid)
    Subjects.complex_subject(user: Subjects.iss_sub(issuer, sub), session: Subjects.opaque(sid))
  end
end
