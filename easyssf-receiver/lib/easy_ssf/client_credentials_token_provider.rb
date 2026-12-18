# frozen_string_literal: true

require "uri"

module EasySsf
  # A TokenProvider (and Authorizer) that obtains access tokens with the OAuth2 client credentials
  # grant (RFC 6749, section 4.4) and caches them until shortly before they expire. Concurrent
  # callers wait for one token request.
  class ClientCredentialsTokenProvider
    include TokenProvider
    include Authorizer
    include TokenInvalidator

    # The lifetime of a token whose response names none, in seconds.
    FALLBACK_LIFETIME = 60
    private_constant :FALLBACK_LIFETIME

    # The token endpoint.
    attr_reader :token_url
    # How tokens are obtained, a ClientCredentialsOptions.
    attr_reader :options

    # +client+ is the Faraday::Connection the token endpoint is called with, +token_url+ the token
    # endpoint, +client_id+ and +client_secret+ the credentials of the receiver, +options+ how
    # tokens are obtained (a ClientCredentialsOptions, the defaults if +nil+).
    def initialize(client, token_url, client_id, client_secret, options: nil)
      @client = client
      @token_url = token_url
      @client_id = client_id
      @client_secret = client_secret
      @options = options || EasySsf.default_client_credentials_options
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

    # The token endpoint and the client id; neither the secret nor the token.
    def inspect
      "#<#{self.class.name} token_url=#{@token_url.inspect} client_id=#{@client_id.inspect}>"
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
      if @options.authenticate_with_request_body
        form["client_id"] = @client_id
        form["client_secret"] = @client_secret
      else
        # RFC 6749, section 2.3.1: the id and secret are form-urlencoded before basic auth
        credentials = "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
        headers["Authorization"] = "Basic #{[credentials].pack("m0")}"
      end
      token_of(post_form(form, headers))
    end

    def post_form(form, headers)
      failure = "could not obtain an access token for the SSF transmitter from #{@token_url}"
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
        raise TransmitterUnavailableError, "the token response of #{@token_url} has no access_token"
      end

      expires_in = Claims.as_int(body["expires_in"])
      expires_in = FALLBACK_LIFETIME if expires_in.nil? || expires_in <= 0
      # renew ahead of the expiry, but still use a short-lived token for most of its lifetime
      window = [@options.expiry_safety_window, expires_in / 4].min
      [token, @options.clock.call + expires_in - window]
    end
  end
end
