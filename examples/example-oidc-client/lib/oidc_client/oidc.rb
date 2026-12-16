# frozen_string_literal: true

require "digest"
require "faraday"
require "json"
require "jwt"
require "openssl"
require "securerandom"
require "uri"

module OidcClient
  # What the application keeps of the ID token: +issuer+ (+iss+), +subject+ (+sub+), +sid+ (the
  # Keycloak session), +username+ (+preferred_username+), +email+, the +id_token+ itself for the
  # logout, and its +claims+ (a Hash with String keys), which EasySsf.subject_matches? compares
  # the subject of an event with.
  LoggedInUser = Data.define(:issuer, :subject, :sid, :username, :email, :id_token, :claims) do
    # Without the ID token.
    def inspect
      "#<#{self.class.name} username=#{username.inspect} subject=#{subject.inspect} sid=#{sid.inspect}>"
    end
  end

  # What a login in progress remembers between the redirect to the provider and the callback:
  # the +state+ of the authorization request, the +nonce+ the ID token has to carry and the PKCE
  # +verifier+.
  LoginState = Data.define(:state, :nonce, :verifier) do
    # Without the values, which are secrets of the login.
    def inspect
      "#<#{self.class.name}>"
    end
  end

  # The login with OpenID Connect, by hand: discovery, the authorization code flow with PKCE, the
  # ID token verified with the jwt gem against the JWK Set of the provider, and the RP-initiated
  # logout. What Spring Security does for the Java example. Not a general OIDC client: enough
  # for the example.
  #
  # Safe for concurrent use.
  class Oidc
    # The login failed: the callback, the token response or the ID token is not what the login
    # expects.
    class LoginError < StandardError; end

    # The provider could not be reached or did not answer as an OpenID Provider does.
    class ProviderError < LoginError; end

    # The scopes of the Java example.
    DEFAULT_SCOPES = %w[openid profile email].freeze
    # The signature algorithms accepted for an ID token; Keycloak signs with RS256 by default.
    ALGORITHMS = %w[RS256 PS256 ES256].freeze
    # The clock skew tolerated for +exp+, in seconds.
    CLOCK_SKEW = 60
    # How long the JWK Set of the provider is used before it is fetched again, in seconds.
    KEYS_MAX_AGE = 600

    # +issuer+ is the OpenID Provider, +client_id+ and +client_secret+ the confidential client,
    # +redirect_uri+ where the provider sends the browser back to. +http_client+ is the
    # <tt>Faraday::Connection</tt> the provider is called with, one with a timeout of ten seconds
    # if +nil+.
    def initialize(issuer:, client_id:, client_secret:, redirect_uri:, scopes: DEFAULT_SCOPES, http_client: nil)
      @issuer = issuer
      @client_id = client_id
      @client_secret = client_secret
      @redirect_uri = redirect_uri
      @scopes = scopes
      @http = http_client || Faraday.new(request: { open_timeout: 5, timeout: 10 })
      @lock = Mutex.new
      @metadata = nil
      @keys = nil
      @keys_at = 0.0
    end

    # Starts a login: returns the authorization URL to send the browser to and the LoginState the
    # session has to remember.
    #
    # Raises ProviderError if the provider cannot be discovered.
    def start_login
      login = LoginState.new(state: SecureRandom.urlsafe_base64(16), nonce: SecureRandom.urlsafe_base64(16),
                             verifier: SecureRandom.urlsafe_base64(32))
      query = {
        "response_type" => "code",
        "client_id" => @client_id,
        "redirect_uri" => @redirect_uri,
        "scope" => @scopes.join(" "),
        "state" => login.state,
        "nonce" => login.nonce,
        "code_challenge" => Oidc.code_challenge(login.verifier),
        "code_challenge_method" => "S256"
      }
      ["#{endpoint("authorization_endpoint")}?#{URI.encode_www_form(query)}", login]
    end

    # The PKCE code challenge of a verifier with the +S256+ method (RFC 7636, section 4.2).
    def self.code_challenge(verifier)
      [Digest::SHA256.digest(verifier)].pack("m0").tr("+/", "-_").delete("=")
    end

    # Finishes a login: exchanges the code of the callback for the tokens and validates the ID
    # token. +login+ is the LoginState of the session (+nil+ if it has none), +params+ the query
    # parameters of the callback. Returns the LoggedInUser.
    #
    # Raises LoginError if the callback does not belong to the login or the ID token is not
    # valid, ProviderError if the provider cannot be reached.
    def finish_login(login, params)
      raise LoginError, "no login in progress" if login.nil?

      error = params["error"].to_s
      raise LoginError, "the provider answered #{error}: #{params["error_description"]}" unless error.empty?
      unless OpenSSL.secure_compare(params["state"].to_s, login.state)
        raise LoginError, "the state of the callback is not the one of the login"
      end

      code = params["code"].to_s
      raise LoginError, "the callback has no code" if code.empty?

      id_token = exchange(code, login.verifier)
      claims = verify_id_token(id_token, login.nonce)
      LoggedInUser.new(issuer: claims["iss"], subject: claims["sub"], sid: claims["sid"],
                       username: claims["preferred_username"] || claims["sub"], email: claims["email"],
                       id_token: id_token, claims: claims)
    end

    # Checks the signature of the ID token against the JWK Set of the provider and the claims
    # OpenID Connect Core 1.0, section 3.1.3.7 requires of a client: +iss+ is the provider, +aud+
    # names the client (and +azp+, if present, is the client), +exp+ has not passed, +nonce+ is
    # the one of the login. Returns the claims, a Hash with String keys.
    #
    # Raises LoginError if the ID token is not valid.
    def verify_id_token(id_token, nonce)
      claims, _header = JWT.decode(
        id_token, nil, true,
        algorithms: ALGORITHMS, jwks: method(:jwks),
        iss: @issuer, verify_iss: true, aud: @client_id, verify_aud: true,
        verify_expiration: true, leeway: CLOCK_SKEW, required_claims: %w[exp sub]
      )
      authorized_party = claims["azp"]
      raise LoginError, "the ID token is not for this client" unless authorized_party.nil? ||
                                                                     authorized_party == @client_id
      unless OpenSSL.secure_compare(claims["nonce"].to_s, nonce.to_s)
        raise LoginError, "the nonce of the ID token is not the one of the login"
      end

      claims
    rescue JWT::ExpiredSignature
      raise LoginError, "the ID token expired"
    rescue JWT::InvalidIssuerError
      raise LoginError, "the ID token was not issued by the provider"
    rescue JWT::InvalidAudError
      raise LoginError, "the ID token is not for this client"
    rescue JWT::DecodeError => e
      raise LoginError, "the ID token could not be verified: #{e.message}"
    end

    # Where to send the browser to end the session at the provider as well (RP-initiated
    # logout), +nil+ if the provider has no +end_session_endpoint+.
    #
    # Raises ProviderError if the provider cannot be discovered.
    def logout_url(user, post_logout_redirect_uri)
      endpoint = discover["end_session_endpoint"].to_s
      return nil if endpoint.empty?

      query = { "id_token_hint" => user.id_token, "post_logout_redirect_uri" => post_logout_redirect_uri,
                "client_id" => @client_id }
      "#{endpoint}?#{URI.encode_www_form(query)}"
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect} client_id=#{@client_id.inspect}>"
    end

    private

    # The metadata of the provider (OpenID Connect Discovery 1.0), fetched once.
    def discover
      @lock.synchronize do
        @metadata ||= begin
          metadata = get_json("#{@issuer.delete_suffix("/")}/.well-known/openid-configuration")
          unless metadata["issuer"] == @issuer
            raise ProviderError, "the provider calls itself #{metadata["issuer"].inspect}, not #{@issuer.inspect}"
          end

          metadata
        end
      end
    rescue ProviderError => e
      raise ProviderError, "could not discover the OpenID Provider #{@issuer}: #{e.message}"
    end

    # An endpoint the provider has to name in its metadata.
    def endpoint(name)
      url = discover[name]
      raise ProviderError, "the OpenID Provider #{@issuer} has no #{name}" unless url.is_a?(String) && !url.empty?

      url
    end

    # The ID token for the authorization code, from the token endpoint; the client authenticates
    # with its secret (+client_secret_basic+) and proves with the PKCE verifier that it started
    # the login.
    def exchange(code, verifier)
      form = { "grant_type" => "authorization_code", "code" => code, "redirect_uri" => @redirect_uri,
               "code_verifier" => verifier }
      # RFC 6749, section 2.3.1: id and secret are form encoded before they are joined
      credentials = "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
      response = @http.post(endpoint("token_endpoint")) do |request|
        request.headers["content-type"] = "application/x-www-form-urlencoded"
        request.headers["accept"] = "application/json"
        request.headers["authorization"] = "Basic #{[credentials].pack("m0")}"
        request.body = URI.encode_www_form(form)
      end
      unless response.status == 200
        raise LoginError, "the token endpoint answered with status #{response.status}: #{response.body.to_s[0, 500]}"
      end

      id_token = parse_object(response.body)["id_token"]
      raise LoginError, "the token response has no id_token" unless id_token.is_a?(String) && !id_token.empty?

      id_token
    rescue Faraday::Error => e
      raise ProviderError, "the token endpoint could not be reached: #{e.message}"
    end

    # The JWK Set of the provider for the jwt gem, which asks again with +kid_not_found+ when the
    # set lacks the key of a token: fetched again then, and when it is older than ten minutes.
    def jwks(options = {})
      uri = endpoint("jwks_uri")
      @lock.synchronize do
        if @keys.nil? || options[:kid_not_found] || monotonic - @keys_at > KEYS_MAX_AGE
          # the keys that sign: Keycloak also publishes the one tokens for it are encrypted with
          keys = Array(get_json(uri)["keys"]).select do |key|
            key.is_a?(Hash) && %w[RSA EC].include?(key["kty"]) && key["use"] != "enc"
          end
          @keys = { keys: keys }
          @keys_at = monotonic
        end
        @keys
      end
    rescue ProviderError => e
      raise ProviderError, "could not fetch the keys of the provider: #{e.message}"
    end

    def get_json(url)
      response = @http.get(url) { |request| request.headers["accept"] = "application/json" }
      raise ProviderError, "#{url} answered with status #{response.status}" unless response.status == 200

      parse_object(response.body)
    rescue Faraday::Error => e
      raise ProviderError, "#{url} could not be reached: #{e.message}"
    end

    def parse_object(body)
      parsed = JSON.parse(body.to_s)
      raise ProviderError, "the provider did not answer with a JSON object" unless parsed.is_a?(Hash)

      parsed
    rescue JSON::ParserError
      raise ProviderError, "the provider did not answer with JSON"
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
