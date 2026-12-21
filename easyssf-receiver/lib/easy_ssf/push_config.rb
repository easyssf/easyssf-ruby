# frozen_string_literal: true

module EasySsf
  # One push endpoint for all transmitters. The default.
  PUSH_ENDPOINTS_SHARED = "shared"
  # A push endpoint for each transmitter, at a path with its name.
  PUSH_ENDPOINTS_PER_TRANSMITTER = "per-transmitter"
  # The shared push endpoint and the ones per transmitter.
  PUSH_ENDPOINTS_BOTH = "both"

  # Push delivery (RFC 8935).
  class PushConfig < Internal::ConfigSection
    # The +Authorization+ header the transmitter has to send, for example <tt>Bearer <secret></tt>.
    # Recommended.
    setting :expected_auth_header, :string, secret: true
    # The URL under which the transmitter reaches the push endpoint of this application, for a
    # stream the receiver registers.
    setting :delivery_endpoint_url, :string
    # Where the push endpoint is mounted, <tt>/ssf/push</tt> by default. Read at
    # <tt>easyssf.receiver.push</tt> only, as it is one for the receiver.
    setting :endpoint_path, :string, "/ssf/push"
    # Which push endpoints the receiver serves (Receiver#push_endpoints): +shared+ (the default),
    # one for all transmitters at the endpoint path, which the issuer of a SET tells apart;
    # +per-transmitter+, one for each transmitter at the endpoint path followed by its name, that
    # only accepts the SETs and the +Authorization+ header of that transmitter; or +both+. Read at
    # <tt>easyssf.receiver.push</tt> only.
    setting :endpoints, :string, PUSH_ENDPOINTS_SHARED

    # The configured mode, PUSH_ENDPOINTS_SHARED if none; +nil+ for an unknown name.
    def push_endpoints
      mode = endpoints.to_s.strip.downcase.tr("_", "-")
      case mode
      when "", PUSH_ENDPOINTS_SHARED then PUSH_ENDPOINTS_SHARED
      when PUSH_ENDPOINTS_PER_TRANSMITTER, PUSH_ENDPOINTS_BOTH then mode
      end
    end
  end
end
