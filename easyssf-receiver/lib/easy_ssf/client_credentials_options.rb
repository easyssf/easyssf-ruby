# frozen_string_literal: true

module EasySsf
  # How a ClientCredentialsTokenProvider obtains tokens. Start from
  # EasySsf.default_client_credentials_options and change it with +with+. The members, all
  # keywords of +new+:
  #
  # +scopes+:: the scopes to request, none by default.
  # +authenticate_with_request_body+:: sends the client credentials in the request body
  #                                    (+client_secret_post+) instead of with HTTP basic
  #                                    authentication (+client_secret_basic+, RFC 6749,
  #                                    section 2.3.1). Without effect on a client that
  #                                    authenticates with its certificate
  #                                    (ClientCredentialsTokenProvider.with_tls_client_authentication)
  #                                    or with a JWT (+with_private_key_jwt+,
  #                                    +with_client_assertion+).
  # +client_assertion_algorithm+:: the JWS algorithm of the client assertion of
  #                                ClientCredentialsTokenProvider.with_private_key_jwt, when the
  #                                default for the key does not suit the authorization server:
  #                                +RS256+, +RS384+, +RS512+, +PS256+, +PS384+ or +PS512+ for an
  #                                RSA key. +nil+ by default.
  # +client_assertion_audience+:: the +aud+ of the client assertion of
  #                               ClientCredentialsTokenProvider.with_private_key_jwt, for an
  #                               authorization server that expects its issuer identifier there
  #                               instead of the token endpoint; the token endpoint if +nil+ or
  #                               blank. Without effect on an assertion the client is given
  #                               (+with_client_assertion+).
  # +expiry_safety_window+:: how long before its expiry a token is renewed, in seconds, 30 by
  #                          default; never more than a quarter of the token's lifetime.
  # +additional_parameters+:: form parameters to send with the token request in addition to the
  #                           grant (a Hash), for extensions of the token endpoint; +grant_type+
  #                           and +scope+ are not replaced.
  # +policy+:: the UriPolicy that decides which redirects of the token endpoint are followed; the
  #            strict one (https, or http on loopback) by default.
  # +timeout+:: how long the token request waits, in seconds; DEFAULT_HTTP_TIMEOUT if +nil+.
  # +max_response_size+:: the largest token response read, in bytes; MAX_RESPONSE_SIZE if +nil+.
  # +clock+:: the clock the expiry is measured by.
  # +logger+:: where the provider warns about a key that is being deprecated; EasySsf.logger by
  #            default.
  ClientCredentialsOptions = Data.define(
    :scopes, :authenticate_with_request_body, :client_assertion_algorithm, :client_assertion_audience,
    :expiry_safety_window, :additional_parameters, :policy, :timeout, :max_response_size, :clock, :logger
  ) do
    def initialize(scopes: [], authenticate_with_request_body: false, client_assertion_algorithm: nil,
                   client_assertion_audience: nil, expiry_safety_window: 30, additional_parameters: {},
                   policy: UriPolicy.new, timeout: nil, max_response_size: nil, clock: SYSTEM_CLOCK, logger: nil)
      super(
        scopes: Array(scopes).map { |scope| scope.to_s.dup.freeze }.freeze,
        authenticate_with_request_body: authenticate_with_request_body ? true : false,
        client_assertion_algorithm: Claims.blank?(client_assertion_algorithm) ? nil : client_assertion_algorithm,
        client_assertion_audience: Claims.blank?(client_assertion_audience) ? nil : client_assertion_audience,
        expiry_safety_window: expiry_safety_window,
        additional_parameters: (additional_parameters || {}).to_h do |name, value|
          [name.to_s.dup.freeze, value.to_s.dup.freeze]
        end.freeze,
        policy: policy || UriPolicy.new, timeout: timeout, max_response_size: max_response_size,
        clock: clock || SYSTEM_CLOCK, logger: logger
      )
    end
  end

  # The defaults of a ClientCredentialsTokenProvider: basic authentication, a 30 second safety
  # window, the strict policy.
  def self.default_client_credentials_options
    ClientCredentialsOptions.new
  end
end
