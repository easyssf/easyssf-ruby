# frozen_string_literal: true

module EasySsf
  # Identifies push delivery in a stream configuration.
  PUSH_URI = "urn:ietf:rfc:8935"

  # Identifies poll delivery in a stream configuration.
  POLL_URI = "urn:ietf:rfc:8936"
  # The name of push delivery in the drafts before SSF 1.0 (the SSE framework), which took it
  # from RISC.
  LEGACY_PUSH_URI = "https://schemas.openid.net/secevent/risc/delivery-method/push"
  # The name of poll delivery in the drafts before SSF 1.0.
  LEGACY_POLL_URI = "https://schemas.openid.net/secevent/risc/delivery-method/poll"

  # How SETs get from the transmitter to the receiver. +to_s+ is the lowercase name, for
  # configuration, logs and metric tags: +push+ or +poll+.
  class DeliveryMethod < Enum
    # The transmitter sends SETs to an endpoint of the receiver (RFC 8935).
    PUSH = value("push")
    # The receiver fetches SETs from an endpoint of the transmitter (RFC 8936).
    POLL = value("poll")

    # The identifier of the delivery method in a stream configuration.
    def uri
      equal?(PUSH) ? PUSH_URI : POLL_URI
    end

    # The name of the delivery method in the drafts before SSF 1.0 (the SSE framework,
    # Profile::SSE_CAEP), which took it from RISC.
    def legacy_uri
      equal?(PUSH) ? LEGACY_PUSH_URI : LEGACY_POLL_URI
    end

    # Whether this is push delivery.
    def push?
      equal?(PUSH)
    end

    # Whether this is poll delivery.
    def poll?
      equal?(POLL)
    end

    class << self
      # The delivery method with the given identifier, of SSF 1.0 or of the drafts before it;
      # +nil+ for any other value.
      def from_uri(uri)
        case uri
        when PUSH_URI, LEGACY_PUSH_URI then PUSH
        when POLL_URI, LEGACY_POLL_URI then POLL
        end
      end

      # The delivery method by its lowercase name as used in configuration (surrounding whitespace
      # and case are ignored), +nil+ otherwise.
      def from_name(name)
        return nil unless name.is_a?(String) || name.is_a?(Symbol)

        from_value(name.to_s.strip.downcase)
      end
    end
  end
end
