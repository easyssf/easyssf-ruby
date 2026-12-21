# frozen_string_literal: true

module EasySsf
  # Client authentication with the secret, with HTTP basic authentication (RFC 6749, section 2.3.1).
  CLIENT_SECRET_BASIC = "client_secret_basic"
  # Client authentication with the secret, in the request body.
  CLIENT_SECRET_POST = "client_secret_post"
  # Client authentication with a JWT signed with the private key of the client (OpenID Connect
  # Core 1.0, section 9; RFC 7523).
  PRIVATE_KEY_JWT = "private_key_jwt"
  # Client authentication with a JWT the client is given instead of one it signs (RFC 7523,
  # section 2.2), such as the service account token of a Kubernetes pod.
  CLIENT_ASSERTION = "client_assertion"
  # Client authentication with the client certificate the HTTP client presents in the TLS
  # handshake, and +client_id+ in the request body (+tls_client_auth+ or
  # +self_signed_tls_client_auth+, RFC 8705, section 2).
  TLS_CLIENT_AUTH = "tls_client_auth"

  # The client credentials grant for the transmitter's endpoints.
  class OAuth2Config < Internal::ConfigSection
    # The token endpoint to obtain access tokens from with the client credentials grant.
    setting :token_uri, :string
    # The client id of this receiver. Optional with +client-assertion+, for an authorization
    # server that tells the client by the assertion.
    setting :client_id, :string
    # The client secret of this receiver. Not needed when it authenticates with its TLS client
    # certificate (+tls-client-auth+) or a JWT (+private-key-jwt+, +client-assertion+).
    setting :client_secret, :string, secret: true
    # The scopes to request.
    setting :scopes, :strings
    # How the client authenticates at the token endpoint: +client_secret_basic+ (also +basic+, the
    # default) or +client_secret_post+ (also +post+) with its secret (RFC 6749, section 2.3.1);
    # +private-key-jwt+ with a JWT signed with the key of <tt>private-key-jwt.private-key</tt>
    # (+private_key_jwt+); +client-assertion+ with a JWT of the platform, read from
    # <tt>client-assertion.file</tt> or provided by the +client_assertion_provider+ of the
    # receiver; or +tls-client-auth+ with the client certificate of the Faraday::Connection given
    # as +http_client+ (+tls_client_auth+ and +self_signed_tls_client_auth+ of RFC 8705). The names
    # are accepted with <tt>-</tt> or <tt>_</tt>.
    setting :client_authentication_method, :string, "client_secret_basic"
    # The JWT the client authenticates with, with the method +private-key-jwt+, a
    # PrivateKeyJwtConfig.
    setting :private_key_jwt, PrivateKeyJwtConfig
    # The JWT of the platform the client authenticates with, with the method +client-assertion+,
    # a ClientAssertionConfig.
    setting :client_assertion, ClientAssertionConfig
    # How long before its expiry an access token is renewed, in seconds; never more than a quarter
    # of the token's lifetime.
    setting :expiry_safety_window, :duration, 30
    # Form parameters to send with the token request in addition to the grant.
    setting :additional_parameters, :string_map

    # Whether the client credentials are sent in the request body (+client_secret_post+) rather
    # than with HTTP basic authentication; +nil+ for an unknown method.
    def authenticates_with_request_body?
      method = authentication_method
      method == CLIENT_SECRET_POST unless method.nil?
    end

    # The configured client authentication method, one of CLIENT_SECRET_BASIC, CLIENT_SECRET_POST,
    # PRIVATE_KEY_JWT, CLIENT_ASSERTION and TLS_CLIENT_AUTH; +nil+ for an unknown name.
    def authentication_method
      method = client_authentication_method.to_s.strip.downcase.tr("-", "_")
      case method
      when "", "basic", CLIENT_SECRET_BASIC then CLIENT_SECRET_BASIC
      when "post", CLIENT_SECRET_POST then CLIENT_SECRET_POST
      when PRIVATE_KEY_JWT, CLIENT_ASSERTION, TLS_CLIENT_AUTH then method
      when "self_signed_tls_client_auth" then TLS_CLIENT_AUTH
      end
    end
  end
end
