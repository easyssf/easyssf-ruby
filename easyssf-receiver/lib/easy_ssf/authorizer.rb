# frozen_string_literal: true

# What a request to the transmitter needs to be accepted, and how a failed call is tried again:
# the Authorizer protocol with the built-in authorizers, the endpoint a request is for, and the
# RetryOptions with the retry loop; a port of +receiver/authorizer.go+ of the Go port.
module EasySsf
  # Adds what a request to the transmitter needs to be accepted: the bearer token of a
  # TokenProvider (BearerToken), fixed headers such as an API key (StaticHeaders), headers for
  # particular endpoints (EndpointHeaders), or anything else, chained with Authorizers. Every call
  # of the receiver to the transmitter goes through one: metadata, JWK Set, stream management and
  # poll requests. The endpoint a request is for is in the request, see EasySsf.endpoint_of.
  #
  # An authorizer that also implements TokenInvalidator is told when the transmitter rejected a
  # request with 401, and the request is sent once more.
  #
  # A duck type: anything that responds to +authorize+ is an authorizer, and so is anything that
  # responds to +call+ where the library takes one (see AuthorizerFunc and EasySsf.as_authorizer).
  # An authorizer is used by several threads at once.
  module Authorizer
    # Adds what the request, the Faraday::Request about to be sent, needs: usually headers
    # (<tt>request.headers["Authorization"] = ...</tt>). Raises a TransmitterUnavailableError if
    # that cannot be obtained.
    def authorize(request)
      raise NotImplementedError, "#{self.class} does not implement authorize(request)"
    end
  end

  class << self
    # The Authorizer in whatever is given as one: the object itself if it responds to +authorize+,
    # an AuthorizerFunc for a callable, a NoAuthorization for +nil+.
    #
    # Raises ArgumentError for anything else.
    def as_authorizer(authorizer)
      return NoAuthorization.new if authorizer.nil?
      return authorizer if authorizer.respond_to?(:authorize)
      return AuthorizerFunc.new(authorizer) if authorizer.respond_to?(:call)

      raise ArgumentError, "#{authorizer.class} is not an Authorizer: it responds to neither authorize nor call"
    end

    # Calls +invalidate+ if the authorizer (or token provider) is a TokenInvalidator, that is, if
    # it responds to +invalidate+; whether it was.
    def invalidate_token(authorizer) # rubocop:disable Naming/PredicateMethod -- the name of the other ports
      return false unless authorizer.respond_to?(:invalidate)

      authorizer.invalidate
      true
    end
  end
end
