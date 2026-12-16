# frozen_string_literal: true

require "uri"

require_relative "http"

module EasySsf
  # Provides the access token the receiver authenticates with when it calls the stream management
  # and poll endpoints of the transmitter. Implement it to obtain the token in another way than
  # the built-in ones: NoToken, FixedToken and ClientCredentialsTokenProvider. A provider that
  # also implements TokenInvalidator (responds to +invalidate+) is told when the transmitter
  # rejected the token.
  #
  # A duck type: anything that responds to +access_token+ is a token provider. It is used by
  # several threads at once.
  module TokenProvider
    # The token to send as bearer token, +nil+ (or <tt>""</tt>) to call the transmitter without
    # authentication.
    #
    # Raises TransmitterUnavailableError if the token could not be obtained.
    def access_token
      raise NotImplementedError, "#{self.class} does not implement access_token"
    end
  end

  # A TokenProvider (and Authorizer) that always sends the same token, for transmitters that hand
  # out long-lived tokens.
  class FixedToken
    include TokenProvider
    include Authorizer

    # +token+ is the access token; +nil+ or <tt>""</tt> for none.
    def initialize(token)
      @token = token.nil? || token.to_s.empty? ? nil : token.to_s.dup.freeze
      freeze
    end

    # The fixed token, +nil+ if there is none.
    def access_token
      @token
    end

    # Sets the fixed token as bearer token, nothing if there is none.
    def authorize(request)
      request.headers["Authorization"] = "Bearer #{@token}" unless @token.nil?
      nil
    end

    # Without the token.
    def inspect
      "FixedToken(...)"
    end
  end

  # A TokenProvider (and Authorizer) for transmitters whose endpoints need no authentication.
  class NoToken
    include TokenProvider
    include Authorizer

    # +nil+: no token.
    def access_token
      nil
    end

    # Changes nothing.
    def authorize(_request)
      nil
    end

    def inspect
      "NoToken()"
    end
  end

  # How a ClientCredentialsTokenProvider obtains tokens. Start from
  # EasySsf.default_client_credentials_options and change it with +with+. The members, all
  # keywords of +new+:
  #
  # +scopes+:: the scopes to request, none by default.
  # +authenticate_with_request_body+:: sends the client credentials in the request body
  #                                    (+client_secret_post+) instead of with HTTP basic
  #                                    authentication (+client_secret_basic+, RFC 6749,
  #                                    section 2.3.1).
  # +expiry_safety_window+:: how long before its expiry a token is renewed, in seconds, 30 by
  #                          default; never more than a quarter of the token's lifetime.
  # +additional_parameters+:: form parameters to send with the token request in addition to the
  #                           grant (a Hash), for extensions of the token endpoint; +grant_type+
  #                           and +scope+ are not replaced.
  # +policy+:: the UriPolicy that decides which redirects of the token endpoint are followed; the
  #            strict one (https, or http on loopback) by default.
  # +timeout+:: how long the token request waits, in seconds; DEFAULT_HTTP_TIMEOUT if +nil+.
  # +max_response_size+:: the largest token response read, in bytes; MAX_RESPONSE_SIZE if +nil+.
  # +clock+:: the clock the expiry is measured by.
  ClientCredentialsOptions = Data.define(
    :scopes, :authenticate_with_request_body, :expiry_safety_window, :additional_parameters, :policy, :timeout,
    :max_response_size, :clock
  ) do
    def initialize(scopes: [], authenticate_with_request_body: false, expiry_safety_window: 30,
                   additional_parameters: {}, policy: UriPolicy.new, timeout: nil, max_response_size: nil,
                   clock: SYSTEM_CLOCK)
      super(
        scopes: Array(scopes).map { |scope| scope.to_s.dup.freeze }.freeze,
        authenticate_with_request_body: authenticate_with_request_body ? true : false,
        expiry_safety_window: expiry_safety_window,
        additional_parameters: (additional_parameters || {}).to_h do |name, value|
          [name.to_s.dup.freeze, value.to_s.dup.freeze]
        end.freeze,
        policy: policy || UriPolicy.new, timeout: timeout, max_response_size: max_response_size,
        clock: clock || SYSTEM_CLOCK
      )
    end
  end

  # The defaults of a ClientCredentialsTokenProvider: basic authentication, a 30 second safety
  # window, the strict policy.
  def self.default_client_credentials_options
    ClientCredentialsOptions.new
  end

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
