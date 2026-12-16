# frozen_string_literal: true

module EasySsf
  # Stream statuses (SSF 1.0, section 8.1.2); an open set.
  module StreamStatusValue
    # The stream delivers events.
    ENABLED = "enabled"
    # The stream holds events back and delivers them when enabled again.
    PAUSED = "paused"
    # The stream delivers no events and drops them.
    DISABLED = "disabled"
  end

  # The configuration of an event stream (SSF 1.0, section 8.1.1), as sent to and returned by the
  # transmitter.
  class StreamConfiguration
    # The members of the stream configuration.
    attr_reader :claims

    def initialize(claims = nil)
      @claims = claims || {}
    end

    class << self
      # A stream the transmitter pushes events to.
      #
      # +endpoint_url+ is the push endpoint of the receiver as the transmitter reaches it,
      # +authorization_header+ the +Authorization+ header the transmitter has to send (+nil+ for
      # none), +events_requested+ the requested event types (alias or URI).
      def push(endpoint_url, authorization_header: nil, events_requested: [], description: nil)
        delivery = { "method" => PUSH_URI, "endpoint_url" => endpoint_url }
        delivery["authorization_header"] = authorization_header unless Claims.blank?(authorization_header)
        build(delivery, events_requested, description)
      end

      # A stream the receiver polls events from.
      def poll(events_requested: [], description: nil)
        build({ "method" => POLL_URI }, events_requested, description)
      end

      private

      def build(delivery, events_requested, description)
        claims = {
          "delivery" => delivery,
          "events_requested" => events_requested.map { |event| EventTypes.resolve(event) }
        }
        claims["description"] = description unless Claims.blank?(description)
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

    # The identifier of the delivery method, see DeliveryMethod#uri.
    def delivery_method_uri
      Claims.string_member(Claims.object_member(@claims, "delivery"), "method")
    end

    # The push endpoint of the receiver or the poll endpoint of the transmitter, +nil+ if absent.
    def delivery_endpoint_url
      Claims.string_member(Claims.object_member(@claims, "delivery"), "endpoint_url")
    end

    def ==(other)
      other.is_a?(StreamConfiguration) && other.claims == @claims
    end

    def inspect
      "#<#{self.class.name} #{@claims.inspect}>"
    end
  end

  # The status of an event stream (SSF 1.0, section 8.1.2): the +stream_id+, the +status+
  # (+enabled+, +paused+ or +disabled+, see StreamStatusValue) and the +reason+ the stream has
  # that status, +nil+ if the transmitter gave none.
  StreamStatus = Data.define(:stream_id, :status, :reason) do
    def initialize(stream_id:, status:, reason: nil)
      super
    end
  end
end
