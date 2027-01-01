# frozen_string_literal: true

require "json"
require "uri"

# Stream management (SSF 1.0, section 8.1): the client of the management API, the stream of the
# receiver, its registration and the verification events; a port of +receiver/stream.go+ of the
# Go port and of +org.easyssf.receiver.stream+.
#
# The parts: StreamError and IssuerMismatchError, here the StreamClient, the ReceiverStream,
# StreamVerification, and StreamRegistrar with its StreamRegistrarState and the helpers that
# compare streams.
module EasySsf
  # Calls the stream management API of one transmitter (SSF 1.0, section 8.1): configuration,
  # status, subjects and verification. The endpoints are discovered from the transmitter metadata.
  # Every stream configuration the transmitter returns is checked to carry the issuer of the
  # metadata before it is accepted (section 8.1.1): the SETs of a stream with another issuer would
  # not verify.
  #
  # Every call blocks until the transmitter answered and raises StreamError if it failed. Safe for
  # concurrent use.
  class StreamClient
    # Where the endpoints come from, a MetadataResolver.
    attr_reader :metadata_resolver
    # What the calls go through, an Authorizer.
    attr_reader :authorizer
    # How a failed call is tried again, a RetryOptions.
    attr_accessor :retry_options
    # How long a call waits for the response, in seconds; DEFAULT_HTTP_TIMEOUT if +nil+.
    attr_accessor :timeout
    # The largest response read, in bytes; MAX_RESPONSE_SIZE if +nil+.
    attr_accessor :max_response_size
    # What waits between two tries of a call (see EasySsf.retrying); <tt>Kernel#sleep</tt>, and
    # for the metadata what the resolver waits with, if +nil+.
    attr_accessor :sleep

    # +metadata_resolver+ finds the endpoints (a MetadataResolver), +client+ is the
    # Faraday::Connection the transmitter is called with. The keywords: +authorizer+ authorizes
    # the calls: an Authorizer, a TokenProvider sent as bearer token, a callable, or +nil+ for no
    # authorization. +retry_options+ is how a failed call is tried again (a RetryOptions), not at
    # all by default; +timeout+ how long a call waits for the response, in seconds;
    # +max_response_size+ the largest response read, in bytes; +policy+ the UriPolicy the
    # redirects are checked with, the one of the resolver by default; +sleep+ what waits between
    # two tries, see #with_sleep.
    def initialize(metadata_resolver, client, authorizer: nil, retry_options: nil, timeout: nil,
                   max_response_size: nil, policy: nil, sleep: nil)
      @metadata_resolver = metadata_resolver
      @client = client
      @authorizer = BearerToken.of(authorizer)
      @policy = policy
      @retry_options = retry_options || RetryOptions.new
      @timeout = timeout
      @max_response_size = max_response_size
      @sleep = sleep
    end

    # The UriPolicy the redirects are checked with.
    def policy
      @policy || @metadata_resolver.policy
    end

    # A client like this one whose calls wait between two tries with +sleep+, a callable given
    # the seconds to wait: a component that can be stopped (the StreamRegistrar) passes a wait its
    # +stop+ interrupts, and a wait that returns +false+ ends the retries (see EasySsf.retrying).
    # This client is not changed.
    def with_sleep(sleep)
      copy = dup
      copy.sleep = sleep
      copy
    end

    # Lists the streams of this receiver (<tt>GET configuration_endpoint</tt>), an Array of
    # StreamConfiguration.
    #
    # Raises IssuerMismatchError if a stream has another issuer than the transmitter, StreamError
    # if the call failed.
    def streams
      body = exchange("GET", configuration_endpoint, nil, Endpoint::CONFIGURATION)
      return [] if body.strip.empty?

      begin
        parsed = JSON.parse(body)
      rescue JSON::ParserError, EncodingError, TypeError => e
        raise StreamError.new(0, e, "The transmitter returned an invalid list of streams")
      end
      case parsed
      when Array then parsed.grep(Hash).map { |element| check_issuer(StreamConfiguration.new(element)) }
      when Hash then [check_issuer(StreamConfiguration.new(parsed))]
      else raise StreamError.new(0, nil, "The transmitter returned an invalid list of streams")
      end
    end

    # Reads the stream with the given identifier (<tt>GET configuration_endpoint?stream_id=</tt>).
    #
    # Raises IssuerMismatchError if the stream has another issuer than the transmitter,
    # StreamError if the call failed.
    def stream(stream_id)
      url = Internal.with_stream_id_query(configuration_endpoint, stream_id)
      check_issuer(parse_stream(exchange("GET", url, nil, Endpoint::CONFIGURATION)))
    end

    # Creates a stream (<tt>POST configuration_endpoint</tt>), see StreamRequest.push and
    # StreamRequest.poll. A StreamConfiguration is taken as until 0.9.0, with all its members
    # sent as they are; that is deprecated and removed in 0.11.0.
    #
    # Raises IssuerMismatchError if the transmitter created the stream with another issuer than
    # its own, the stream must not be used then; StreamError if the call failed.
    def create_stream(stream)
      members = Internal.members_of(stream, "create_stream with a StreamConfiguration")
      check_issuer(parse_stream(exchange("POST", configuration_endpoint, members, Endpoint::CONFIGURATION)))
    end

    # Updates the members of a stream the request says (<tt>PATCH configuration_endpoint</tt>),
    # the others are left as they are: <tt>StreamRequest.new(description: "...")</tt> changes
    # the description. A Hash of members is taken as until 0.9.0; that is deprecated and removed
    # in 0.11.0.
    #
    # Raises IssuerMismatchError if the stream has another issuer than the transmitter,
    # StreamError if the call failed.
    def update_stream(stream_id, changes)
      members = Internal.members_of(changes, "update_stream(stream_id, changes) with a Hash")
      body = Internal.with_stream_id(members, stream_id)
      check_issuer(parse_stream(exchange("PATCH", configuration_endpoint, body, Endpoint::CONFIGURATION)))
    end

    # Replaces the configuration of a stream (<tt>PUT configuration_endpoint</tt>). A
    # StreamConfiguration is taken as until 0.9.0, with all its members sent as they are; that
    # is deprecated and removed in 0.11.0.
    #
    # Raises IssuerMismatchError if the stream has another issuer than the transmitter,
    # StreamError if the call failed.
    def replace_stream(stream_id, stream)
      members = Internal.members_of(stream, "replace_stream with a StreamConfiguration")
      body = Internal.with_stream_id(members, stream_id)
      check_issuer(parse_stream(exchange("PUT", configuration_endpoint, body, Endpoint::CONFIGURATION)))
    end

    # Deletes a stream (<tt>DELETE configuration_endpoint?stream_id=</tt>).
    #
    # Raises StreamError if the call failed.
    def delete_stream(stream_id)
      url = Internal.with_stream_id_query(configuration_endpoint, stream_id)
      exchange("DELETE", url, nil, Endpoint::CONFIGURATION)
      nil
    end

    # Reads the status of a stream (<tt>GET status_endpoint</tt>), a StreamStatus.
    #
    # Raises StreamError if the call failed.
    def status(stream_id)
      url = Internal.with_stream_id_query(endpoint(:status_endpoint), stream_id)
      parse_status(exchange("GET", url, nil, Endpoint::STATUS))
    end

    # Enables, pauses or disables a stream (<tt>POST status_endpoint</tt>): +status+ is one of
    # StreamStatusValue, +reason+ optional. Returns the StreamStatus.
    #
    # Raises StreamError if the call failed.
    def update_status(stream_id, status, reason: nil)
      body = { "status" => status }
      body["reason"] = reason unless Claims.blank?(reason)
      parse_status(exchange("POST", endpoint(:status_endpoint), Internal.with_stream_id(body, stream_id),
                            Endpoint::STATUS))
    end

    # Asks the transmitter to send events about the subject (a subject identifier, see Subjects);
    # +verified+ tells whether the receiver has verified the subject
    # (<tt>POST add_subject_endpoint</tt>).
    #
    # Raises StreamError if the call failed.
    def add_subject(stream_id, subject, verified: false)
      body = Internal.with_stream_id({ "subject" => subject, "verified" => verified ? true : false }, stream_id)
      exchange("POST", endpoint(:add_subject_endpoint), body, Endpoint::ADD_SUBJECT)
      nil
    end

    # Asks the transmitter to no longer send events about the subject
    # (<tt>POST remove_subject_endpoint</tt>).
    #
    # Raises StreamError if the call failed.
    def remove_subject(stream_id, subject)
      body = Internal.with_stream_id({ "subject" => subject }, stream_id)
      exchange("POST", endpoint(:remove_subject_endpoint), body, Endpoint::REMOVE_SUBJECT)
      nil
    end

    # Asks the transmitter to send a verification event on the stream
    # (<tt>POST verification_endpoint</tt>, SSF 1.0, section 8.1.4.1); +state+, if given, is
    # echoed in the event.
    #
    # Raises StreamError if the call failed.
    def request_verification(stream_id, state: nil)
      body = {}
      body["state"] = state unless Claims.blank?(state)
      exchange("POST", endpoint(:verification_endpoint), Internal.with_stream_id(body, stream_id),
               Endpoint::VERIFICATION)
      nil
    end

    def inspect
      "#<#{self.class.name} #{@metadata_resolver.issuer.inspect}>"
    end

    private

    # A stream belongs to the transmitter the metadata was obtained from (SSF 1.0, section 8.1.1,
    # +iss+); SETs of a stream with another issuer would not verify against that transmitter's
    # keys and issuer, so such a stream is refused wherever it comes from.
    def check_issuer(stream)
      raise IssuerMismatchError.new(@metadata_resolver.issuer, stream) if stream.issuer != @metadata_resolver.issuer

      stream
    end

    def configuration_endpoint
      endpoint(:configuration_endpoint)
    end

    # The endpoint of the metadata with the given name.
    def endpoint(name)
      begin
        metadata = @metadata_resolver.resolve(sleep: @sleep)
      rescue StandardError => e
        raise StreamError.new(0, e, "The SSF transmitter metadata is not available")
      end
      url = metadata.public_send(name)
      raise StreamError.new(0, nil, "The SSF transmitter metadata has no #{name}") if Claims.blank?(url)

      url
    end

    # Calls the endpoint and returns the body of a successful response.
    def exchange(method, url, body, endpoint)
      begin
        response = EasySsf.exchange(
          @client, method, url,
          authorizer: @authorizer, policy: policy, retry_options: @retry_options, timeout: @timeout,
          max_response_size: @max_response_size, json_body: body.nil? ? nil : JSON.generate(body),
          endpoint: endpoint, sleep: @sleep || Kernel.method(:sleep)
        )
      rescue StandardError => e
        # the endpoint is one the transmitter provides and may hold a token: named by what it is
        # for, not by its URL
        raise StreamError.new(0, e, "#{method} at the #{what(endpoint)} of the transmitter failed")
      end
      unless response.successful?
        raise StreamError.new(
          response.status, nil,
          "#{method} at the #{what(endpoint)} of the transmitter failed with status #{response.status}" \
          "#{error_of(response.body)}"
        )
      end

      response.body
    end

    # What an endpoint of the transmitter is for, for a message that does not name its URL.
    def what(endpoint)
      "#{endpoint.to_s.tr("-_", "  ")} endpoint"
    end

    # What the transmitter says about a failed call, for the message of the error, which is
    # logged and shown by health checks: the error code of an error document if it is one that is
    # known (SSF 1.0 leaves the body of an error response open, transmitters answer with +err+ or
    # with the +error+ of OAuth 2.0), and nothing else. The description is text of the
    # transmitter, which may quote a URL or echo the rejected stream configuration with the
    # +authorization_header+ of the push endpoint, and so may what it puts where a code belongs.
    def error_of(response_body)
      begin
        document = Claims.parse(response_body)
      rescue ArgumentError
        return ""
      end
      code = %w[err error].filter_map { |member| EasySsf.known_error_code(document[member]) }.first
      code.nil? ? "" : ": #{code}"
    end

    def parse_stream(body)
      StreamConfiguration.new(parse_object(body))
    end

    def parse_status(body)
      StreamStatus.from_claims(parse_object(body))
    end

    def parse_object(body)
      Claims.parse(body)
    rescue ArgumentError => e
      raise StreamError.new(0, e, "The transmitter returned an invalid response")
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # The endpoint with the query parameter +stream_id+: one it has already is replaced, the rest
    # of the URL stays as it is written.
    def self.with_stream_id_query(endpoint, stream_id)
      base, query = endpoint.to_s.split("?", 2)
      parameters = query.to_s.split("&").reject do |parameter|
        parameter.empty? || parameter.split("=", 2).first.to_s.match?(/\A(?:stream_id|stream%5[fF]id)\z/)
      end
      parameters << "stream_id=#{URI.encode_www_form_component(stream_id.to_s)}"
      "#{base}?#{parameters.join("&")}"
    end

    # The body of a create, update or replace: the claims of a StreamRequest, or what the caller
    # gave as until 0.9.0, a StreamConfiguration or a Hash, with a deprecation warning that names
    # the caller of the stream client.
    def self.members_of(given, what)
      return given.claims if given.is_a?(StreamRequest)

      warn "#{what} is deprecated and removed in 0.11.0, use a StreamRequest", category: :deprecated, uplevel: 2
      given.is_a?(StreamConfiguration) ? given.claims.dup : given.to_h
    end

    # The body of a request about a stream: the +stream_id+ first, then the members of +body+.
    def self.with_stream_id(body, stream_id)
      { "stream_id" => stream_id }.merge(body)
    end
  end
end
