# frozen_string_literal: true

require "openssl"

# Push delivery (RFC 8935): the +Authorization+ header and the body in, the status and the error
# document out. PushHandler#handle is what every framework adapter calls;
# <tt>easy_ssf/rack</tt> mounts it on Rack. The port of +receiver/push.go+ and of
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
  # One endpoint can serve all transmitters of a receiver, as the +iss+ of a SET tells its
  # transmitter: #handle. A receiver may as well give every transmitter an endpoint of its own, a
  # path with the name of the transmitter for instance: #handle_for, with the issuer of the
  # transmitter the endpoint belongs to. Such an endpoint knows the transmitter without reading
  # the SET, so it checks the +Authorization+ header before it reads the body also where the
  # receiver has several transmitters (#authenticate_for).
  #
  # Safe for concurrent use. The expected header is a secret: it is compared in constant time and
  # appears neither in #inspect nor in the log, and neither does the SET.
  class PushHandler
    include PushEndpoint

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

    # The endpoint of one transmitter, the one with the given issuer, see #handle_for: mount it at
    # a path of its own, POST only. A PushEndpoint.
    def for_transmitter(transmitter_issuer)
      TransmitterEndpoint.new(self, transmitter_issuer)
    end

    # Checks the +Authorization+ header of a push request (+nil+ or <tt>""</tt> if none) before
    # its body is read, so that a caller that is not the transmitter cannot make the endpoint read
    # a body of up to MAX_SET_SIZE. Optional: #handle checks the header as well. Returns the
    # PushResponse to send without reading the body, or +nil+ if the body is to be read and
    # passed to #handle: the header is the expected one, none is expected, or the expected one
    # depends on the issuer of the SET.
    def authenticate(authorization_header, delivery: DeliveryMethod::PUSH)
      return nil unless @by_issuer.nil? && !authenticated?(@fixed, authorization_header.to_s)

      unauthenticated(nil, DeliveryMethod.of(delivery))
    end

    # Checks the +Authorization+ header of a push request to the endpoint of one transmitter, the
    # one with the given issuer, before its body is read. Returns the PushResponse to send without
    # reading the body, or +nil+ if the body is to be read and passed to #handle_for.
    def authenticate_for(transmitter_issuer, authorization_header, delivery: DeliveryMethod::PUSH)
      return nil if authenticated?(expected(transmitter_issuer), authorization_header.to_s)

      unauthenticated(transmitter_issuer, DeliveryMethod.of(delivery))
    end

    # Handles a push request: the +Authorization+ header of the request (+nil+ or <tt>""</tt> if
    # none) and the body, the SET in JWS compact serialization (a String of any encoding, read as
    # bytes); +delivery+ is how the SET is counted. Returns a PushResponse; never raises for a
    # request.
    def handle(authorization_header, body, delivery: DeliveryMethod::PUSH)
      delivery = DeliveryMethod.of(delivery)
      refused = authenticate(authorization_header, delivery: delivery)
      return refused unless refused.nil?

      encoded_set = decode(body)
      return encoded_set if encoded_set.is_a?(PushResponse)

      unless @by_issuer.nil?
        issuer = EasySsf.unverified_issuer(encoded_set)
        unless authenticated?(expected(issuer), authorization_header.to_s)
          return unauthenticated(@processor.known_issuer(encoded_set), delivery)
        end
      end
      process(encoded_set, delivery)
    end

    # Handles a push request to the endpoint of one transmitter, the one with the given issuer:
    # the header is the one of that transmitter, and the SET has to be one of that transmitter. A
    # SET with the +iss+ of another transmitter of the receiver is rejected as +invalid_issuer+
    # although the receiver could verify it: it came to the wrong endpoint, with the header of
    # another transmitter. Never raises for a request, as #handle.
    def handle_for(transmitter_issuer, authorization_header, body, delivery: DeliveryMethod::PUSH)
      delivery = DeliveryMethod.of(delivery)
      refused = authenticate_for(transmitter_issuer, authorization_header, delivery: delivery)
      return refused unless refused.nil?

      encoded_set = decode(body)
      return encoded_set if encoded_set.is_a?(PushResponse)

      issuer = EasySsf.unverified_issuer(encoded_set)
      if issuer.nil?
        # RFC 8417 requires iss: not a SET
        @metrics.set_received(transmitter_issuer, delivery, SetOutcome::INVALID)
        return PushResponse.error(
          HTTP_BAD_REQUEST, ErrorCode::INVALID_REQUEST, "The SET cannot be parsed or has no issuer"
        )
      end
      if issuer != transmitter_issuer
        @logger.debug { "Rejecting SET at the endpoint of another transmitter transmitter=#{transmitter_issuer}" }
        @metrics.set_received(transmitter_issuer, delivery, SetOutcome::INVALID)
        return PushResponse.error(
          HTTP_BAD_REQUEST, ErrorCode::INVALID_ISSUER, "The SET was not issued by the transmitter of this endpoint"
        )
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

    # The push endpoint of one transmitter: PushHandler#authenticate_for and
    # PushHandler#handle_for with its issuer.
    class TransmitterEndpoint
      include PushEndpoint

      def initialize(handler, issuer)
        @handler = handler
        @issuer = issuer
        freeze
      end

      def authenticate(authorization_header, delivery: DeliveryMethod::PUSH)
        @handler.authenticate_for(@issuer, authorization_header, delivery: delivery)
      end

      def handle(authorization_header, body, delivery: DeliveryMethod::PUSH)
        @handler.handle_for(@issuer, authorization_header, body, delivery: delivery)
      end

      def inspect
        "#<EasySsf::PushEndpoint transmitter=#{@issuer.inspect}>"
      end
    end
    private_constant :TransmitterEndpoint

    private

    # The +Authorization+ header the transmitter with the given issuer has to send, blank if none.
    def expected(issuer)
      return @fixed if @by_issuer.nil?
      return "" if Claims.blank?(issuer)

      @by_issuer.call(issuer).to_s.strip
    end

    # The SET of a request body, or the PushResponse to a body that cannot be one.
    def decode(body)
      raw = body.to_s
      if raw.bytesize > MAX_SET_SIZE
        return PushResponse.error(HTTP_TOO_LARGE, ErrorCode::INVALID_REQUEST, "The SET is too large")
      end

      encoded_set = raw.dup.force_encoding(Encoding::UTF_8)
      unless encoded_set.valid_encoding?
        return PushResponse.error(HTTP_BAD_REQUEST, ErrorCode::INVALID_REQUEST, "The SET is not UTF-8")
      end

      encoded_set.strip
    end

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
