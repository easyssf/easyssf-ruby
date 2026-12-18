# frozen_string_literal: true

require "faraday"

module EasySsf
  # The key of the entry in the +context+ of a request (<tt>request.options.context</tt> of a
  # Faraday::Request) that names the endpoint the request is for; the request context of the Go
  # port, the +extensions+ of the Python port.
  ENDPOINT_EXTENSION = "easyssf.endpoint"

  # The endpoints of the transmitter a request can be for, for an Authorizer that treats
  # endpoints differently. An open set of String constants: a custom caller may name an endpoint
  # of its own.
  module Endpoint
    # The transmitter configuration metadata.
    METADATA = "metadata"
    # The JWK Set.
    JWKS = "jwks"
    # The token endpoint of the client credentials grant.
    TOKEN = "token"
    # The configuration endpoint of the stream management API.
    CONFIGURATION = "configuration"
    # The status endpoint.
    STATUS = "status"
    # The add subject endpoint.
    ADD_SUBJECT = "add_subject"
    # The remove subject endpoint.
    REMOVE_SUBJECT = "remove_subject"
    # The verification endpoint.
    VERIFICATION = "verification"
    # The poll endpoint of the stream.
    POLL = "poll"
  end

  class << self
    # Marks the request, a Faraday::Request, with the endpoint it is for (see Endpoint) and
    # returns it. The marker is the ENDPOINT_EXTENSION entry of <tt>request.options.context</tt>;
    # the context Hash is replaced, not changed, as a request shares the one of its connection.
    def with_endpoint(request, endpoint)
      request.options ||= Faraday::RequestOptions.new # a request not built by a connection has none
      context = request.options.context
      context = context.is_a?(Hash) ? context.dup : {}
      context[ENDPOINT_EXTENSION] = endpoint
      request.options.context = context
      request
    end

    # The endpoint the request is for, +nil+ if unknown. +request+ is a Faraday::Request, or the
    # Faraday::Env an adapter or middleware sees it as.
    def endpoint_of(request)
      options = if request.respond_to?(:options) then request.options
                elsif request.respond_to?(:request) then request.request
                end
      context = options.context if options.is_a?(Faraday::RequestOptions)
      endpoint = context[ENDPOINT_EXTENSION] if context.is_a?(Hash)
      endpoint.is_a?(String) && !endpoint.empty? ? endpoint : nil
    end
  end
end
