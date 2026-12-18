# frozen_string_literal: true

module EasySsf
  # Push delivery (RFC 8935).
  class PushConfig < Internal::ConfigSection
    # The +Authorization+ header the transmitter has to send, for example <tt>Bearer <secret></tt>.
    # Recommended.
    setting :expected_auth_header, :string, secret: true
    # The URL under which the transmitter reaches the push endpoint of this application, for a
    # stream the receiver registers.
    setting :delivery_endpoint_url, :string
    # Where the push endpoint is mounted, <tt>/ssf/push</tt> by default.
    setting :endpoint_path, :string, "/ssf/push"
  end
end
