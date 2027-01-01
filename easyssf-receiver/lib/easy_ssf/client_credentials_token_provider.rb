# frozen_string_literal: true

require "uri"

module EasySsf
  # A TokenProvider (and Authorizer) that obtains access tokens with the OAuth2 client credentials
  # grant (RFC 6749, section 4.4) and caches them until shortly before they expire. Concurrent
  # callers wait for one token request.
  #
  # The client authenticates with its secret (+client_secret_basic+, or +client_secret_post+ with
  # <tt>ClientCredentialsOptions#authenticate_with_request_body</tt>), or with its TLS client
  # certificate, see with_tls_client_authentication, or with a JWT it signs with its private key,
  # see with_private_key_jwt, or with a JWT of the platform it runs on, see with_client_assertion.
  class ClientCredentialsTokenProvider
    include TokenProvider
    include Authorizer
    include TokenInvalidator

    # The lifetime of a token whose response names none, in seconds.
    FALLBACK_LIFETIME = 60
    private_constant :FALLBACK_LIFETIME

    # A provider for a client that authenticates with its X.509 certificate in the TLS handshake,
    # OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705, section 2): the methods
    # +tls_client_auth+ and +self_signed_tls_client_auth+, which differ only in how the
    # authorization server checks the certificate. The token request names the client with
    # +client_id+ (RFC 8705, section 2) and carries no secret.
    #
    # The certificate is not part of the request, the HTTP client presents it: give a
    # Faraday::Connection whose +ssl+ options have the key material (+client_cert+ and
    # +client_key+). The access tokens of such a client are usually bound to its certificate
    # (RFC 8705, section 3), so the calls to the transmitter have to present it as well: give the
    # stream client and the poller the same connection. +token_url+ is the token endpoint; of an
    # authorization server that publishes +mtls_endpoint_aliases+ (RFC 8705, section 5) the
    # +token_endpoint+ of those.
    def self.with_tls_client_authentication(client, token_url, client_id, options: nil)
      new(client, token_url, client_id, nil, options: options, authentication: :tls)
    end

    # A provider for a client that authenticates with a JWT it is given instead of one it signs
    # (RFC 7523, section 2.2): the token of the workload that the platform issues, such as the
    # projected service account token of a Kubernetes pod, accepted by an authorization server
    # that federates with the issuer of the platform. +assertions+ is a ClientAssertionProvider or
    # a callable (see EasySsf.as_client_assertion_provider); the assertion is asked for with every
    # token request. +client_id+ is sent as +client_id+; +nil+ or blank sends none, for an
    # authorization server that tells the client by the assertion alone.
    def self.with_client_assertion(client, token_url, client_id, assertions, options: nil)
      new(client, token_url, Claims.blank?(client_id) ? nil : client_id.strip, nil,
          options: options, authentication: :client_assertion,
          assertions: EasySsf.as_client_assertion_provider(assertions))
    end

    # A provider for a client that authenticates with a JWT it signs with its private key, the
    # method +private_key_jwt+ (OpenID Connect Core 1.0, section 9; RFC 7523, sections 2.2 and 3).
    # The authorization server verifies the JWT with the public key registered for the client, as
    # a certificate or in its JWK Set. Every token request carries a new assertion that is valid
    # for a minute, with the client id as +iss+ and +sub+, a +jti+ of its own and the token
    # endpoint as +aud+, unless <tt>ClientCredentialsOptions#client_assertion_audience</tt> names
    # another audience.
    #
    # +private_key+ is the RSA or EC key to sign with (an OpenSSL::PKey), see
    # EasySsf.load_private_key. The algorithm is +RS256+ for an RSA key and +ES256+, +ES384+ or
    # +ES512+ by the curve of an EC key, unless
    # <tt>ClientCredentialsOptions#client_assertion_algorithm</tt> names another one that fits the
    # key. A key of the curve P-256 is used with a warning, as +ES256+ is being deprecated
    # (draft-jones-jose-update-alg-recommendations); prefer an RSA key of 3072 bits or more or the
    # curve P-384. +key_id+ is the +kid+ header of the assertion, by which an authorization server
    # picks the key from the JWK Set of the client; +nil+ sends none.
    #
    # +certificate+ is the certificate of the private key (an OpenSSL::X509::Certificate), for an
    # authorization server that finds the key of the client by its certificate, Microsoft Entra
    # ID for instance: the assertion then names it in its <tt>x5t#S256</tt> header, the SHA-256
    # thumbprint of its DER encoding (RFC 7515, section 4.1.8), next to the +kid+ if one is set.
    # Entra looks for the thumbprint and not for a +kid+; with the algorithm +PS256+ that is what
    # it documents for its certificate credentials. Not yet tried against an Entra tenant.
    #
    # The assertion has the +typ+ header +JWT+ and the claim +nbf+, the time it was issued at.
    # Both are optional in RFC 7523 and listed by Microsoft Entra ID; an authorization server
    # that validates +nbf+ and whose clock is behind the receiver's by more than it tolerates
    # refuses the assertion as not yet valid.
    #
    # Raises ArgumentError for an empty client id, a key that is not a private RSA or EC key, an
    # algorithm that does not fit the key, and a certificate that is not the one of the private
    # key.
    def self.with_private_key_jwt(client, token_url, client_id, private_key, key_id: nil, certificate: nil,
                                  options: nil)
      options ||= EasySsf.default_client_credentials_options
      signer = ClientAssertionSigner.new(client_id, private_key, key_id: key_id, certificate: certificate,
                                                                 algorithm: options.client_assertion_algorithm)
      if signer.algorithm == "ES256"
        # draft-jones-jose-update-alg-recommendations-00, section 3.1: deprecated
        (options.logger || EasySsf.logger).warn do
          "The client assertions are signed with ES256: algorithms on 256-bit elliptic curves are being " \
            "deprecated for JOSE, use an RSA key of 3072 bits or more or an EC key of the curve P-384 or P-521 " \
            "client=#{client_id} token_endpoint=#{token_url}"
        end
      end
      new(client, token_url, client_id, nil, options: options, authentication: :private_key_jwt, signer: signer)
    end

    # The token endpoint.
    attr_reader :token_url
    # How tokens are obtained, a ClientCredentialsOptions.
    attr_reader :options

    # +client+ is the Faraday::Connection the token endpoint is called with, +token_url+ the token
    # endpoint, +client_id+ and +client_secret+ the credentials of the receiver, +options+ how
    # tokens are obtained (a ClientCredentialsOptions, the defaults if +nil+). The other keywords
    # are the ones of the <tt>with_...</tt> factories, not API.
    def initialize(client, token_url, client_id, client_secret, options: nil, authentication: :secret, signer: nil,
                   assertions: nil)
      @client = client
      @token_url = token_url
      @client_id = client_id
      @client_secret = client_secret
      @options = options || EasySsf.default_client_credentials_options
      @authentication = authentication
      @assertion_signer = signer
      @assertions = assertions
      @refresh = Mutex.new # serializes the token request
      @state = Mutex.new # guards the cached token
      @cached = nil
      @expires_at = nil
    end

    # The cached token while it is valid, a new one otherwise.
    #
    # Raises TransmitterUnavailableError if the token endpoint could not be called, answered with
    # an error status or without an +access_token+.
    def access_token
      @refresh.synchronize do
        cached = valid_token
        next cached unless cached.nil?

        token, expires_at = request_token
        @state.synchronize do
          @cached = token
          @expires_at = expires_at
        end
        token
      end
    end

    # Forgets the cached token: the next #access_token requests a new one.
    def invalidate
      @state.synchronize do
        @cached = nil
        @expires_at = nil
      end
      nil
    end

    # Sets the current access token as bearer token.
    def authorize(request)
      request.headers["Authorization"] = "Bearer #{access_token}"
      nil
    end

    # The token endpoint, the client id and how the client authenticates; neither the secret, the
    # key nor the token.
    def inspect
      "#<#{self.class.name} token_url=#{@token_url.inspect} client_id=#{@client_id.inspect} " \
        "authentication=#{@authentication}>"
    end

    private

    def valid_token
      @state.synchronize do
        @cached if !@cached.nil? && !@expires_at.nil? && @options.clock.call < @expires_at
      end
    end

    def request_token
      form = { "grant_type" => "client_credentials" }
      form["scope"] = @options.scopes.join(" ") unless @options.scopes.empty?
      @options.additional_parameters.each do |name, value|
        form[name] = value unless %w[grant_type scope].include?(name)
      end
      headers = { "Accept" => Internal::JSON_TYPE, "Content-Type" => "application/x-www-form-urlencoded" }
      authenticate(form, headers)
      token_of(post_form(form, headers))
    end

    # Adds what authenticates the client to the token request.
    def authenticate(form, headers)
      case @authentication
      when :private_key_jwt, :client_assertion
        assertion = @authentication == :client_assertion ? provided_client_assertion : signed_client_assertion
        # RFC 7523, section 2.2; client_id is not needed, but some servers ask for it
        form["client_id"] = @client_id unless Claims.blank?(@client_id)
        form["client_assertion_type"] = CLIENT_ASSERTION_TYPE
        form["client_assertion"] = assertion
      when :tls
        # RFC 8705, section 2: the certificate authenticates, client_id tells whose
        form["client_id"] = @client_id
      else
        if @options.authenticate_with_request_body
          form["client_id"] = @client_id
          form["client_secret"] = @client_secret
        else
          # RFC 6749, section 2.3.1: the id and secret are form-urlencoded before basic auth
          credentials =
            "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
          headers["Authorization"] = "Basic #{[credentials].pack("m0")}"
        end
      end
    end

    def signed_client_assertion
      audience = @options.client_assertion_audience&.strip || @token_url
      @assertion_signer.sign(audience, @options.clock.call)
    rescue StandardError => e
      raise TransmitterUnavailableError.new(
        "could not sign the client assertion for the token endpoint #{Uris.for_message(@token_url)}", cause: e
      )
    end

    def provided_client_assertion
      if @assertions.nil?
        raise TransmitterUnavailableError,
              "there is no client assertion provider for the token endpoint #{Uris.for_message(@token_url)}"
      end

      begin
        assertion = @assertions.client_assertion
      rescue StandardError => e
        raise TransmitterUnavailableError.new(
          "could not obtain the client assertion for the token endpoint #{Uris.for_message(@token_url)}", cause: e
        )
      end
      unless assertion.is_a?(String) && !Claims.blank?(assertion)
        raise TransmitterUnavailableError,
              "there is no client assertion for the token endpoint #{Uris.for_message(@token_url)}"
      end

      assertion.strip
    end

    def post_form(form, headers)
      failure = "could not obtain an access token for the SSF transmitter from #{Uris.for_message(@token_url)}"
      begin
        response = EasySsf.send_request(
          @client, "POST", @token_url,
          policy: @options.policy, timeout: @options.timeout, max_response_size: @options.max_response_size,
          headers: headers, body: URI.encode_www_form(form), endpoint: Endpoint::TOKEN
        )
      rescue Faraday::Error, Timeout::Error, ResponseTooLargeError, UriPolicyError => e
        raise TransmitterUnavailableError.new(failure, cause: e)
      end
      unless response.successful?
        raise TransmitterUnavailableError, "#{failure}: the token endpoint answered with status #{response.status}"
      end

      begin
        Claims.parse(response.body)
      rescue ArgumentError => e
        raise TransmitterUnavailableError.new(failure, cause: e)
      end
    end

    # The token of a token response and when to renew it.
    def token_of(body)
      token = body["access_token"]
      unless token.is_a?(String) && !Claims.blank?(token)
        raise TransmitterUnavailableError, "the token response of #{Uris.for_message(@token_url)} has no access_token"
      end

      expires_in = Claims.as_int(body["expires_in"])
      expires_in = FALLBACK_LIFETIME if expires_in.nil? || expires_in <= 0
      # renew ahead of the expiry, but still use a short-lived token for most of its lifetime
      window = [@options.expiry_safety_window, expires_in / 4].min
      [token, @options.clock.call + expires_in - window]
    end
  end
end
