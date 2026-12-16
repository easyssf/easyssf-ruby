# frozen_string_literal: true

# Stream management (SSF 1.0, section 8.1): the client of the management API, the stream of the
# receiver, its registration and the verification events; a port of +receiver/stream.go+ of the
# Go port and of +org.easyssf.receiver.stream+.
#
# The parts: here the errors, the StreamClient and the ReceiverStream, +stream/verification+
# (StreamVerification) and +stream/registrar+ (StreamRegistrar with its state and the helpers
# that compare streams).

require "json"
require "uri"

require_relative "errors"
require_relative "authorizer"
require_relative "event"
require_relative "transmitter"

module EasySsf
  # A call to the stream management API of the transmitter failed: the transmitter could not be
  # called, or answered with an error status.
  class StreamError < Error
    # The HTTP status the transmitter answered with, 0 if it did not answer.
    attr_reader :status
    # What failed, without the cause.
    attr_reader :detail

    # +status+ is the HTTP status the transmitter answered with, 0 if it did not answer, +cause+
    # the underlying error, +nil+ if there is none, +message+ what failed. The message of the
    # error is +message+, followed by the one of the cause if there is one.
    def initialize(status, cause, message)
      @status = status
      @cause = cause
      @detail = message
      super(cause.nil? ? message : "#{message}: #{cause.message}")
    end
  end

  # The HTTP status a failed call to the stream management API was answered with, 0 if +error+ is
  # not a StreamError (nor caused by one) or the transmitter did not answer.
  def self.stream_status_of(error)
    StreamError.of(error)&.status || 0
  end

  # The transmitter returned a stream whose issuer is not the issuer the transmitter metadata was
  # obtained from (SSF 1.0, section 8.1.1). Such a stream must not be used: its SETs would not
  # verify.
  class IssuerMismatchError < Error
    # The issuer of the transmitter.
    attr_reader :expected_issuer
    # The stream the transmitter returned (a StreamConfiguration), for example to delete it if it
    # was created.
    attr_reader :stream

    # +expected_issuer+ is the issuer of the transmitter, +stream+ the stream the transmitter
    # returned. The message says which stream was returned with which issuer instead of which.
    def initialize(expected_issuer, stream)
      @expected_issuer = expected_issuer
      @stream = stream
      super("The transmitter returned stream #{stream.stream_id} with the issuer #{stream.issuer.inspect} " \
            "instead of #{expected_issuer.inspect}")
    end
  end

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

    # Creates a stream (<tt>POST configuration_endpoint</tt>), see StreamConfiguration.push and
    # StreamConfiguration.poll.
    #
    # Raises IssuerMismatchError if the transmitter created the stream with another issuer than
    # its own, the stream must not be used then; StreamError if the call failed.
    def create_stream(stream)
      check_issuer(parse_stream(exchange("POST", configuration_endpoint, stream.claims, Endpoint::CONFIGURATION)))
    end

    # Updates the given members of a stream (<tt>PATCH configuration_endpoint</tt>), the others
    # are left as they are. +changes+ is a Hash of the members.
    #
    # Raises IssuerMismatchError if the stream has another issuer than the transmitter,
    # StreamError if the call failed.
    def update_stream(stream_id, changes)
      body = Internal.with_stream_id(changes, stream_id)
      check_issuer(parse_stream(exchange("PATCH", configuration_endpoint, body, Endpoint::CONFIGURATION)))
    end

    # Replaces the configuration of a stream (<tt>PUT configuration_endpoint</tt>).
    #
    # Raises IssuerMismatchError if the stream has another issuer than the transmitter,
    # StreamError if the call failed.
    def replace_stream(stream_id, stream)
      body = Internal.with_stream_id(stream.claims, stream_id)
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
        raise StreamError.new(0, e, "#{method} #{url} failed")
      end
      unless response.successful?
        raise StreamError.new(response.status, nil,
                              "#{method} #{url} failed with status #{response.status}: #{response.text}")
      end

      response.body
    end

    def parse_stream(body)
      StreamConfiguration.new(parse_object(body))
    end

    def parse_status(body)
      claims = parse_object(body)
      StreamStatus.new(
        stream_id: Claims.string_member(claims, "stream_id"), status: Claims.string_member(claims, "status"),
        reason: Claims.string_member(claims, "reason")
      )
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

    # The body of a request about a stream: the +stream_id+ first, then the members of +body+.
    def self.with_stream_id(body, stream_id)
      { "stream_id" => stream_id }.merge(body)
    end
  end

  # Holds the configuration of the stream this receiver gets its events from, once it is known:
  # after the StreamRegistrar has registered or looked up the stream at the transmitter. Safe for
  # concurrent use: the registrar sets the configuration on its thread, the others read it.
  class ReceiverStream
    # +configuration+ is the StreamConfiguration if it is known already.
    def initialize(configuration = nil)
      @mutex = Mutex.new
      @configuration = configuration
    end

    # The configuration of the stream (a StreamConfiguration), +nil+ as long as it is not known.
    def configuration
      @mutex.synchronize { @configuration }
    end

    # Sets the configuration once the stream is known; the +set_configuration+ of the Python port.
    def configuration=(configuration)
      @mutex.synchronize { @configuration = configuration }
    end

    # The identifier of the stream, +nil+ as long as it is not known.
    def stream_id
      configuration&.stream_id
    end

    # The audiences of the SETs of the stream, empty as long as they are not known.
    def audience
      configuration&.audience || []
    end

    # The poll endpoint of a stream with poll delivery, +nil+ as long as the stream is not known
    # or it is delivered otherwise.
    def poll_endpoint_url
      configuration = self.configuration
      return nil if configuration.nil? || configuration.delivery_method_uri != POLL_URI

      configuration.delivery_endpoint_url
    end

    def inspect
      "#<#{self.class.name} #{configuration.inspect}>"
    end
  end
end

require_relative "stream/verification"
require_relative "stream/registrar"
