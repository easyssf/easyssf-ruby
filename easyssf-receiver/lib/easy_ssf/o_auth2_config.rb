# frozen_string_literal: true

module EasySsf
  # The client credentials grant for the transmitter's endpoints.
  class OAuth2Config < Internal::ConfigSection
    # The token endpoint to obtain access tokens from with the client credentials grant.
    setting :token_uri, :string
    # The client id of this receiver.
    setting :client_id, :string
    # The client secret of this receiver.
    setting :client_secret, :string, secret: true
    # The scopes to request.
    setting :scopes, :strings
    # How the client authenticates at the token endpoint (RFC 6749, section 2.3.1):
    # +client_secret_basic+ (also +basic+, the default) or +client_secret_post+ (also +post+).
    setting :client_authentication_method, :string, "client_secret_basic"
    # How long before its expiry an access token is renewed, in seconds; never more than a quarter
    # of the token's lifetime.
    setting :expiry_safety_window, :duration, 30
    # Form parameters to send with the token request in addition to the grant.
    setting :additional_parameters, :string_map

    # Whether the client credentials are sent in the request body (+client_secret_post+) rather
    # than with HTTP basic authentication; +nil+ for an unknown method.
    def authenticates_with_request_body?
      case client_authentication_method.to_s.strip.downcase
      when "", "basic", "client_secret_basic" then false
      when "post", "client_secret_post" then true
      end
    end
  end
end
