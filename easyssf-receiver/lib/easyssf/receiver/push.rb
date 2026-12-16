# frozen_string_literal: true

require "json"
require "openssl"

require_relative "errors"
require_relative "metrics"
require_relative "processor"
require_relative "verifier"

# Push delivery (RFC 8935): the +Authorization+ header and the body in, the status and the error
# document out. PushHandler#handle is what every framework adapter calls;
# <tt>easyssf/receiver/rack</tt> mounts it on Rack. The port of +receiver/push.go+ and of
# +push.py+ of the Python port.
module EasySsf
  # The content type of an error document.
  PUSH_CONTENT_TYPE = "application/json"
  # The language of the description in the error document, sent as +Content-Language+ header
  # (RFC 8935, section 2.3).
  PUSH_CONTENT_LANGUAGE = "en"
  # The error code of a push request whose transmitter could not be authenticated (RFC 8935,
  # section 2.4).
  AUTHENTICATION_FAILED = "authentication_failed"

  # The response to a push request (RFC 8935, section 2.2 to 2.4).
  #
  # +status+ is the HTTP status, +body+ the JSON error document (a Hash with +err+ and
  # +description+), +nil+ if the response has no body; send it with the PUSH_CONTENT_TYPE and
  # PUSH_CONTENT_LANGUAGE headers.
  PushResponse = Data.define(:status, :body) do
    # A response with an error document.
    def self.error(status, code, description)
      new(status: status, body: { "err" => code, "description" => description }.freeze)
    end

    def initialize(status:, body: nil)
      super
    end

    # Whether the SET was accepted.
    def accepted?
      status == 202
    end

    # The error document as JSON (a String), +nil+ if the response has no body.
    def body_bytes
      body.nil? ? nil : JSON.generate(body)
    end
  end

  # Handles SETs delivered using HTTP push (RFC 8935). Frameworks call #handle with the
  # +Authorization+ header and the body and send the returned response; EasySsf::Rack::PushApp
  # does that for Rack.
  #
  # A SET is verified and handled before it is acknowledged with 202 Accepted. Invalid SETs are
  # rejected with 400 Bad Request and an error document. When the SET could not be processed for a
  # reason the transmitter is not responsible for (its keys are temporarily not retrievable, an
  # event handler failed) a 5xx status asks it to deliver the SET again.
  #
  # The processing runs on the thread that calls #handle, the thread of the request. The Python
  # port moves it to a task of its own, shielded from the cancellation of the caller, so that a
  # transmitter that disconnects does not cancel the handlers; a thread is not cancelled when the
  # transmitter disconnects, so there is nothing to shield here. An exception in a handler
  # becomes a 500 and the dedup store releases the claim.
  #
  # Safe for concurrent use. The expected header is a secret: it is compared in constant time and
  # appears neither in #inspect nor in the log, and neither does the SET.
  class PushHandler
    HTTP_ACCEPTED = 202
    HTTP_BAD_REQUEST = 400
    HTTP_UNAUTHORIZED = 401
    HTTP_TOO_LARGE = 413
    HTTP_INTERNAL_ERROR = 500
    HTTP_UNAVAILABLE = 503
    private_constant :HTTP_ACCEPTED, :HTTP_BAD_REQUEST, :HTTP_UNAUTHORIZED, :HTTP_TOO_LARGE, :HTTP_INTERNAL_ERROR,
                     :HTTP_UNAVAILABLE

    # The processor the SETs go to.
    attr_reader :processor

    # A handler for a receiver with several transmitters: the +Authorization+ header a
    # transmitter has to send is looked up by the issuer of the SET, which is read before the SET
    # is verified. +expected+ (or the block) responds to +call+, is given the issuer and returns
    # the header, +nil+ or blank for none (the +ExpectedAuthorizationHeaders+ of the Python port).
    def self.by_issuer(processor, expected = nil, &block)
      raise ArgumentError, "by_issuer takes the expected headers or a block, not both" if !expected.nil? && !block.nil?

      expected = block if expected.nil?
      raise ArgumentError, "by_issuer needs the expected headers, something that responds to call" unless
        expected.respond_to?(:call)

      new(processor, by_issuer: expected)
    end

    # +processor+ is the Processor the SETs go to, +expected_authorization_header+ the
    # +Authorization+ header every request must carry, exactly; +nil+ or blank accepts any
    # request. See PushHandler.by_issuer for several transmitters.
    def initialize(processor, expected_authorization_header: nil, by_issuer: nil)
      @processor = processor
      @fixed = expected_authorization_header.to_s.strip.freeze
      @by_issuer = by_issuer
      @metrics = processor.metrics
      @logger = processor.logger
    end

    # Handles a push request: the +Authorization+ header of the request (+nil+ or <tt>""</tt> if
    # none) and the body, the SET in JWS compact serialization (a String of any encoding, read as
    # bytes); +delivery+ is how the SET is counted. Returns a PushResponse; never raises for a
    # request.
    def handle(authorization_header, body, delivery: DeliveryMethod::PUSH)
      delivery = DeliveryMethod.of(delivery)
      given = authorization_header.to_s
      return unauthenticated(nil, delivery) if @by_issuer.nil? && !authenticated?(@fixed, given)

      raw = body.to_s
      if raw.bytesize > MAX_SET_SIZE
        return PushResponse.error(HTTP_TOO_LARGE, ErrorCode::INVALID_REQUEST, "The SET is too large")
      end

      encoded_set = raw.dup.force_encoding(Encoding::UTF_8)
      unless encoded_set.valid_encoding?
        return PushResponse.error(HTTP_BAD_REQUEST, ErrorCode::INVALID_REQUEST, "The SET is not UTF-8")
      end

      encoded_set = encoded_set.strip
      unless @by_issuer.nil?
        issuer = EasySsf.unverified_issuer(encoded_set)
        expected = issuer.nil? ? nil : @by_issuer.call(issuer)
        return unauthenticated(issuer, delivery) unless authenticated?(expected.to_s, given)
      end
      process(encoded_set, delivery)
    end

    def inspect
      mode = if @by_issuer.nil?
               @fixed.empty? ? "open" : "fixed header"
             else
               "by issuer"
             end
      "#<#{self.class.name} #{mode}>"
    end

    private

    # Whether the given header is the expected one; anything goes if none is expected. Compared
    # in constant time, as bytes: OpenSSL.secure_compare compares digests, so the time does not
    # tell the length of the expected header either.
    def authenticated?(expected, given)
      return true if Claims.blank?(expected)

      OpenSSL.secure_compare(expected.b, given.b)
    end

    def unauthenticated(issuer, delivery)
      @metrics.set_received(issuer, delivery, SetOutcome::UNAUTHENTICATED)
      PushResponse.error(HTTP_UNAUTHORIZED, AUTHENTICATION_FAILED, "The transmitter could not be authenticated")
    end

    def process(encoded_set, delivery)
      @processor.process(encoded_set, delivery)
      PushResponse.new(status: HTTP_ACCEPTED)
    rescue RejectedError => e
      @logger.debug { "Rejecting SET code=#{e.code} description=#{e.description}" }
      PushResponse.error(HTTP_BAD_REQUEST, e.code, e.description)
    rescue TransmitterUnavailableError => e
      @logger.warn { "Could not verify SET, asking the transmitter to deliver it again: #{e.message}" }
      PushResponse.new(status: HTTP_UNAVAILABLE)
    rescue InProgressError
      # temporary: the transmitter delivers the SET again
      PushResponse.new(status: HTTP_UNAVAILABLE)
    rescue StoreError => e
      @logger.error { "The dedup store failed, asking the transmitter to deliver the SET again: #{e.message}" }
      PushResponse.new(status: HTTP_INTERNAL_ERROR)
    rescue HandlingError
      # logged per handler by the processor
      PushResponse.new(status: HTTP_INTERNAL_ERROR)
    rescue StandardError => e
      wrapped(e)
    end

    # The response to an error wrapped by a handler or store of the application.
    def wrapped(error)
      rejected = RejectedError.of(error)
      return PushResponse.error(HTTP_BAD_REQUEST, rejected.code, rejected.description) unless rejected.nil?
      return PushResponse.new(status: HTTP_UNAVAILABLE) unless TransmitterUnavailableError.of(error).nil?

      @logger.error do
        "Processing the SET failed, asking the transmitter to deliver it again: #{error.class.name}: #{error.message}"
      end
      PushResponse.new(status: HTTP_INTERNAL_ERROR)
    end
  end
end
