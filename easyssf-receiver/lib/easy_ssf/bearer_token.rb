# frozen_string_literal: true

module EasySsf
  # An Authorizer that sends the access token of a TokenProvider as bearer token (RFC 6750); none
  # if the provider gives +nil+ or <tt>""</tt>. It passes an +invalidate+ on to the provider.
  #
  # BearerToken.of is the lenient factory the library uses for what it is given as +authorizer+,
  # the +BearerToken+ function of the Python port; +new+ always wraps a token provider.
  class BearerToken
    include Authorizer

    # An Authorizer for whatever authenticates the calls to the transmitter: a provider that is an
    # Authorizer itself (+FixedToken+, +ClientCredentialsTokenProvider+) is returned as it is,
    # +nil+ gives a NoAuthorization, a TokenProvider (anything that responds to +access_token+) a
    # BearerToken, and a callable an AuthorizerFunc.
    #
    # Raises ArgumentError for anything else.
    def self.of(provider)
      return NoAuthorization.new if provider.nil?
      return provider if provider.respond_to?(:authorize)
      return new(provider) if provider.respond_to?(:access_token)
      return AuthorizerFunc.new(provider) if provider.respond_to?(:call)

      raise ArgumentError, "#{provider.class} is neither an Authorizer nor a TokenProvider"
    end

    # +provider+ is the TokenProvider: anything that responds to +access_token+.
    def initialize(provider)
      unless provider.respond_to?(:access_token)
        raise ArgumentError, "#{provider.class} is not a TokenProvider, it does not respond to access_token"
      end

      @provider = provider
      freeze
    end

    # Sets the +Authorization+ header to the token of the provider, if it has one.
    def authorize(request)
      token = @provider.access_token
      request.headers["Authorization"] = "Bearer #{token}" unless token.nil? || token.to_s.empty?
      nil
    end

    # Tells the provider to forget its cached token, if it caches one.
    def invalidate
      EasySsf.invalidate_token(@provider)
      nil
    end

    def inspect
      "BearerToken(#{@provider.inspect})"
    end
  end
end
