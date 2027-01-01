# frozen_string_literal: true

require "openssl"

module EasySsf
  # The configuration of an event stream (SSF 1.0, section 8.1.1), as a transmitter returns it:
  # what the receiver asked for, completed by what the transmitter supplies. What a receiver
  # asks of a stream is a StreamRequest, which a transmitter reads strictly with
  # StreamRequest.parse and completes with StreamConfiguration.of.
  class StreamConfiguration
    # The members of the stream configuration.
    attr_reader :claims

    def initialize(claims = nil)
      @claims = claims || {}
    end

    class << self
      # Deprecated since 0.10.0, removed in 0.11.0: what a receiver asks of a stream is a
      # StreamRequest, use StreamRequest.push.
      def push(endpoint_url, authorization_header: nil, events_requested: [], description: nil)
        warn "StreamConfiguration.push is deprecated and removed in 0.11.0, use StreamRequest.push",
             category: :deprecated, uplevel: 1
        new(StreamRequest.push(endpoint_url, authorization_header: authorization_header,
                                             events_requested: events_requested, description: description).claims)
      end

      # Deprecated since 0.10.0, removed in 0.11.0: what a receiver asks of a stream is a
      # StreamRequest, use StreamRequest.poll.
      def poll(events_requested: [], description: nil)
        warn "StreamConfiguration.poll is deprecated and removed in 0.11.0, use StreamRequest.poll",
             category: :deprecated, uplevel: 1
        new(StreamRequest.poll(events_requested: events_requested, description: description).claims)
      end

      # Completes a request to the configuration a transmitter answers with (SSF 1.0, section
      # 8.1.1): the members the transmitter supplies next to what the receiver asked for. The
      # +Authorization+ header of a push delivery is left out, as it is a secret of the receiver.
      #
      # +request+ is what the receiver asked for (a StreamRequest), +stream_id+ the identifier
      # the transmitter gave the stream, +issuer+ the +iss+ of the SETs of the stream, +audience+
      # their +aud+, +events_supported+ the event types (alias or URI) the transmitter can
      # deliver on it. +events_delivered+ are the event types delivered: those asked for that
      # are supported if +nil+, all supported ones if the request asked for none. +delivery+ is
      # the delivery as the transmitter has it, with the poll endpoint for instance; the one of
      # the request, or poll delivery, if +nil+. +min_verification_interval+ says how often the
      # receiver may ask for a verification, +inactivity_timeout+ after how long without a sign
      # of the receiver the transmitter may pause, disable or delete the stream, both in seconds.
      #
      # Raises ArgumentError if the stream identifier or the issuer is empty.
      def of(request, stream_id:, issuer:, audience: [], events_supported: [], events_delivered: nil, delivery: nil,
             min_verification_interval: nil, inactivity_timeout: nil)
        raise ArgumentError, "the stream_id must not be empty" if Claims.blank?(stream_id)
        raise ArgumentError, "the issuer must not be empty" if Claims.blank?(issuer)

        supported = events_supported.map { |event| EventTypes.resolve(event) }.uniq
        requested = request.events_requested
        delivered =
          if !events_delivered.nil? then events_delivered.map { |event| EventTypes.resolve(event) }.uniq
          elsif !requested.nil? then requested.select { |event| supported.include?(event) }
          else supported.dup
          end
        delivery ||= request.delivery || StreamDelivery.poll
        claims = {
          "stream_id" => stream_id, "iss" => issuer, "aud" => audience.to_a.dup,
          "delivery" => delivery.without_authorization_header.claims, "events_supported" => supported
        }
        claims["events_requested"] = requested.dup unless requested.nil?
        claims["events_delivered"] = delivered
        claims["description"] = request.description unless request.description.nil?
        claims["min_verification_interval"] = min_verification_interval.to_i unless min_verification_interval.nil?
        claims["inactivity_timeout"] = inactivity_timeout.to_i unless inactivity_timeout.nil?
        new(claims)
      end
    end

    # The +stream_id+, +nil+ if the transmitter has not assigned one.
    def stream_id
      Claims.string_member(@claims, "stream_id")
    end

    # The +iss+, the issuer of the SETs of this stream.
    def issuer
      Claims.string_member(@claims, "iss")
    end

    # The audiences of the SETs of this stream, empty if unknown.
    def audience
      Claims.audiences(@claims["aud"])
    end

    # The +events_supported+ of the transmitter.
    def events_supported
      Claims.strings(@claims["events_supported"])
    end

    # The +events_requested+ by the receiver.
    def events_requested
      Claims.strings(@claims["events_requested"])
    end

    # The +events_delivered+ on this stream.
    def events_delivered
      Claims.strings(@claims["events_delivered"])
    end

    # The +description+.
    def description
      Claims.string_member(@claims, "description")
    end

    # How the SETs are delivered, a StreamDelivery; +nil+ if the configuration has no +delivery+
    # with a method.
    def delivery
      StreamDelivery.from_claims(@claims["delivery"])
    end

    # The identifier of the delivery method, see DeliveryMethod#uri.
    def delivery_method_uri
      Claims.string_member(Claims.object_member(@claims, "delivery"), "method")
    end

    # The push endpoint of the receiver or the poll endpoint of the transmitter, +nil+ if absent.
    def delivery_endpoint_url
      Claims.string_member(Claims.object_member(@claims, "delivery"), "endpoint_url")
    end

    # How often the receiver may ask for a verification (+min_verification_interval+), in
    # seconds; +nil+ if the transmitter does not say.
    def min_verification_interval
      seconds("min_verification_interval")
    end

    # After how long without a sign of the receiver the transmitter may pause, disable or delete
    # the stream (+inactivity_timeout+), in seconds; +nil+ if it does not say.
    def inactivity_timeout
      seconds("inactivity_timeout")
    end

    # What a receiver asked for, read from this configuration: its delivery, requested events
    # and description, a StreamRequest.
    def request
      StreamRequest.from_claims(@claims)
    end

    # Whether this stream is what the request asks for, so that a receiver can use it as it is:
    # the same delivery (method and, for push, endpoint), the +Authorization+ header the request
    # names, the same requested events, aliases resolved, and for every member a transmitter
    # defines for itself the value the request has, of the stream and of the delivery. A
    # transmitter that does not return the header, as it is a secret, or returns none or another
    # value for a property, does not satisfy the request: the receiver sends it again then.
    def satisfies?(request)
      requested = request.delivery
      return false unless requested.nil? || delivery_satisfies?(requested)
      return false unless Internal.holds?(@claims, request.additional_properties)
      return true if request.events_requested.nil?

      request.events_requested.to_set == events_requested.to_set { |event| EventTypes.resolve(event) }
    end

    # The first member a transmitter supplies (+iss+, +aud+, +events_supported+,
    # +events_delivered+) that the given claims have with another value than this stream, for a
    # transmitter that refuses a replace that changes one (SSF 1.0, section 8.1.1.4); +nil+ if
    # there is none.
    def mismatch_of_transmitter_supplied(claims)
      other = StreamConfiguration.new(claims)
      return "iss" if claims.key?("iss") && other.issuer != issuer
      return "aud" if claims.key?("aud") && other.audience != audience
      return "events_supported" if claims.key?("events_supported") && other.events_supported != events_supported
      return "events_delivered" if claims.key?("events_delivered") && other.events_delivered != events_delivered

      nil
    end

    def ==(other)
      other.is_a?(StreamConfiguration) && other.claims == @claims
    end

    # The configuration without the +Authorization+ header of a push delivery, which is a secret.
    def inspect
      "#<#{self.class.name} stream_id=#{stream_id.inspect} issuer=#{issuer.inspect} audience=#{audience.inspect} " \
        "delivery=#{delivery.inspect} events_delivered=#{events_delivered.inspect}>"
    end

    private

    def seconds(name)
      value = @claims[name]
      value.is_a?(Numeric) && value.respond_to?(:finite?) && value.finite? && !value.negative? ? value.to_i : nil
    end

    def delivery_satisfies?(requested)
      delivery = self.delivery
      return false if delivery.nil? || !requested.same_target_as?(delivery)

      header = requested.authorization_header
      return false unless header.nil? || same_secret?(header, delivery.authorization_header)

      Internal.holds?(Claims.object_member(@claims, "delivery") || {}, requested.additional_properties)
    end

    # A secret: compared without saying how much of it is the same by the time it takes, and on
    # digests, as the lengths may differ.
    def same_secret?(expected, actual)
      actual.is_a?(String) &&
        OpenSSL.secure_compare(OpenSSL::Digest::SHA256.digest(expected), OpenSSL::Digest::SHA256.digest(actual))
    end
  end
end
