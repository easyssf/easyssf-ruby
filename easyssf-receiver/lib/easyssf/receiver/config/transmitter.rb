# frozen_string_literal: true

require "uri"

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

  # The stream at the transmitter.
  class StreamConfig < Internal::ConfigSection
    # +none+ (the default, STREAM_MANAGEMENT_NONE) or +receiver+ (STREAM_MANAGEMENT_RECEIVER).
    setting :management, :string, STREAM_MANAGEMENT_NONE
    # The stream to look up, if the transmitter assigned one out of band.
    setting :id, :string
    # The event types to request (alias or URI).
    setting :events_requested, :strings
    # The description of the stream.
    setting :description, :string
    # Deletes a stream the receiver created when it shuts down.
    setting :delete_on_shutdown, :boolean, false
  end

  # How the poller backs off on 429 and +Retry-After+.
  class RateLimitConfig < Internal::ConfigSection
    # How long to pause after a 429 without a +Retry-After+ header, in seconds; zero polls again
    # at the regular interval.
    setting :fallback_backoff, :duration, 0
    # The longest pause a +Retry-After+ header or the fallback can cause, 5 minutes by default.
    setting :max_backoff, :duration, 300
  end

  # Poll delivery (RFC 8936).
  class PollConfig < Internal::ConfigSection
    # The poll endpoint of the stream, if the stream is not looked up or registered by the receiver.
    setting :endpoint_url, :string
    # Whether polling starts with the receiver; +true+ by default.
    setting :auto_startup, :boolean, true
    # The time between two polls, 10 seconds by default.
    setting :interval, :duration, 10
    # How long the first poll waits after the start, in seconds.
    setting :initial_delay, :duration, 0
    # The maximum number of SETs fetched with one request, 100 by default.
    setting :max_events, :integer, 100
    # Asks the transmitter to hold a request until SETs are available (RFC 8936, section 2.5).
    setting :long_polling, :boolean, false
    # How long the transmitter holds a request, 30 seconds by default.
    setting :long_polling_hold, :duration, 30
    # How the poller backs off on 429 and +Retry-After+, a RateLimitConfig.
    setting :rate_limit, RateLimitConfig
  end

  # How SETs are verified.
  class SetValidationConfig < Internal::ConfigSection
    # The JWS algorithms accepted; +RS256+ while empty.
    setting :accepted_algorithms, :strings
    # The minimum RSA key size in bits, 0 for any.
    setting :min_rsa_key_size, :integer, 2048
    # Requires the +typ+ header of <tt>secevent+jwt</tt>.
    setting :require_type_header, :boolean, true
    # +strict+ (the default) or +legacy+; a SubjectCompatibilityMode is accepted as well.
    setting :subject_compatibility, :string, "strict"
    # How far in the future a SET may be issued, in seconds; a minute by default.
    setting :clock_skew, :duration, 60
    # Accepts SETs the transmitter issued for other receivers as well.
    setting :allow_any_audience, :boolean, false
  end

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

  # The settings of one transmitter.
  class TransmitterConfig < Internal::ConfigSection
    # The JWS algorithms a receiver can be configured to accept, the asymmetric ones.
    SUPPORTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
    private_constant :SUPPORTED_ALGORITHMS

    # The issuer of the transmitter, the +iss+ claim of its SETs. Required.
    setting :transmitter_issuer, :string
    # Where the transmitter publishes its metadata, if not at the locations derived from the issuer.
    setting :transmitter_metadata_url, :string
    # Where the transmitter publishes its keys, if not in its metadata.
    setting :transmitter_jwks_url, :string
    # Accepts +http+ for the issuer and the endpoints on hosts other than loopback. For
    # development only.
    setting :allow_insecure_http, :boolean, false
    # The audience the SETs must be addressed to, this receiver. Learned from the stream when the
    # receiver registers or looks it up.
    setting :expected_audience, :string
    # +push+ (the default) or +poll+; a DeliveryMethod or its Symbol is accepted as well.
    setting :delivery_method, :string, "push"
    # A fixed bearer token for the management and poll endpoints, instead of the client
    # credentials grant of OAuth2.
    setting :transmitter_access_token, :string, secret: true
    # Obtains access tokens for the management and poll endpoints, an OAuth2Config.
    setting :oauth2, OAuth2Config
    # Headers sent with every call to the transmitter besides the bearer token: an API key, a
    # tenant, whatever the transmitter wants.
    setting :headers, :string_map, secret: true
    # The stream at the transmitter, a StreamConfig.
    setting :stream, StreamConfig
    # Poll delivery, a PollConfig.
    setting :poll, PollConfig
    # How SETs are verified, a SetValidationConfig.
    setting :set_validation, SetValidationConfig
    # Push delivery, a PushConfig.
    setting :push, PushConfig

    # The configured delivery method, a DeliveryMethod; +nil+ for an unknown name.
    def delivery
      return delivery_method if delivery_method.is_a?(DeliveryMethod)

      name = delivery_method.to_s.strip.downcase
      name.empty? ? DeliveryMethod::PUSH : DeliveryMethod.from_name(name)
    end

    # Whether the receiver looks the stream up or registers it, and learns the audience from it.
    def registers_stream?
      stream.management.to_s == STREAM_MANAGEMENT_RECEIVER || !Claims.blank?(stream.id)
    end

    # The configured mode, a SubjectCompatibilityMode; +nil+ for an unknown name.
    def subject_compatibility
      mode = set_validation.subject_compatibility
      return mode if mode.is_a?(SubjectCompatibilityMode)

      name = mode.to_s.strip.downcase
      name.empty? ? SubjectCompatibilityMode::STRICT : SubjectCompatibilityMode.from_value(name)
    end

    # The accepted algorithms, +RS256+ while none are configured.
    def effective_accepted_algorithms
      algorithms = Array(set_validation.accepted_algorithms)
      algorithms.empty? ? ["RS256"] : algorithms.dup
    end

    # Checks the settings of the transmitter named +name+. Returns what is wrong, one String per
    # failure, each prefixed with the key of the setting; empty if the settings are usable. Pure.
    def validate(name = DEFAULT_TRANSMITTER_NAME)
      prefix = Internal.config_prefix(name)
      if Claims.blank?(transmitter_issuer)
        return ["#{prefix}transmitter-issuer: The issuer of the SSF transmitter must be configured"]
      end

      failures = []
      issuer_failure = Internal.check_issuer(transmitter_issuer, allow_insecure_http)
      failures << "#{prefix}transmitter-issuer: #{issuer_failure}" unless issuer_failure.nil?
      validate_endpoints(prefix, failures)
      effective_accepted_algorithms.each do |algorithm|
        next if SUPPORTED_ALGORITHMS.include?(algorithm.to_s.strip)

        failures << "#{prefix}set-validation.accepted-algorithms: Not an asymmetric signature algorithm: #{algorithm}"
      end
      delivery = self.delivery
      failures << "#{prefix}delivery-method: must be push or poll" if delivery.nil?
      if subject_compatibility.nil?
        failures << "#{prefix}set-validation.subject-compatibility: must be strict or legacy"
      end
      if Claims.blank?(expected_audience) && !registers_stream? && !set_validation.allow_any_audience
        failures <<
          "#{prefix}expected-audience: The audience of the SETs must be known: set #{prefix}expected-audience, " \
          "or let the receiver look the stream up (#{prefix}stream.management = \"receiver\" or " \
          "#{prefix}stream.id), " \
          "or set #{prefix}set-validation.allow-any-audience = true to accept SETs the transmitter issued for " \
          "other receivers as well"
      end
      validate_oauth2(prefix, failures)
      if stream.management.to_s == STREAM_MANAGEMENT_RECEIVER && delivery.equal?(DeliveryMethod::PUSH) &&
         Internal.empty?(push.delivery_endpoint_url)
        failures <<
          "#{prefix}push.delivery-endpoint-url: A stream managed by the receiver needs the URL under which the " \
          "transmitter reaches the push endpoint of this application"
      end
      validate_poll(prefix, failures) if delivery.equal?(DeliveryMethod::POLL)
      failures
    end

    private

    # The endpoints of the transmitter must pass the UriPolicy.
    def validate_endpoints(prefix, failures)
      [
        ["transmitter-metadata-url", transmitter_metadata_url, "transmitter metadata URL"],
        ["transmitter-jwks-url", transmitter_jwks_url, "the JWK Set URL"],
        ["oauth2.token-uri", oauth2.token_uri, "the token endpoint"],
        ["poll.endpoint-url", poll.endpoint_url, "the poll endpoint"]
      ].each do |key, value, description|
        next if Internal.empty?(value)

        failure = Internal.check_endpoint(value, description, allow_insecure_http)
        failures << "#{prefix}#{key}: #{failure}" unless failure.nil?
      end
    end

    def validate_oauth2(prefix, failures)
      if oauth2.authenticates_with_request_body?.nil?
        failures << "#{prefix}oauth2.client-authentication-method: must be client_secret_basic or client_secret_post"
      end
      [
        ["oauth2.token-uri", oauth2.token_uri],
        ["poll.endpoint-url", poll.endpoint_url],
        ["push.delivery-endpoint-url", push.delivery_endpoint_url]
      ].each do |key, value|
        next if Internal.empty?(value) || Internal.absolute_uri?(value)

        failures << "#{prefix}#{key}: must be an absolute URI with a host: #{value}"
      end
      return unless Claims.blank?(transmitter_access_token) && !Internal.empty?(oauth2.token_uri) &&
                    (Claims.blank?(oauth2.client_id) || Claims.blank?(oauth2.client_secret))

      failures <<
        "#{prefix}oauth2.client-id: #{prefix}oauth2.client-id and #{prefix}oauth2.client-secret are required to " \
        "obtain access tokens from #{prefix}oauth2.token-uri"
    end

    def validate_poll(prefix, failures)
      if Internal.empty?(poll.endpoint_url) && !registers_stream?
        failures <<
          "#{prefix}poll.endpoint-url: POLL delivery needs the poll endpoint of the stream: set " \
          "#{prefix}poll.endpoint-url, #{prefix}stream.id or #{prefix}stream.management = \"receiver\""
      end
      return unless poll.interval <= 0 || poll.max_events < 1 || poll.rate_limit.max_backoff <= 0 ||
                    (poll.long_polling && poll.long_polling_hold <= 0)

      failures <<
        "#{prefix}poll: interval, long-polling-hold and rate-limit.max-backoff must be positive, " \
        "max-events at least 1"
    end
  end

  # Private helpers of the receiver, not API.
  module Internal
    # The prefix of the keys of the transmitter with the given name.
    def self.config_prefix(name)
      return "#{CONFIGURATION_SECTION}." if name == DEFAULT_TRANSMITTER_NAME

      "#{CONFIGURATION_SECTION}.transmitters.#{name}."
    end

    # Whether an optional String setting has no value: +nil+ or <tt>""</tt>.
    def self.empty?(value)
      value.nil? || (value.respond_to?(:empty?) && value.empty?)
    end

    # Whether the value is a URI with a scheme and a host.
    def self.absolute_uri?(value)
      uri = URI.parse(value.to_s)
      !uri.scheme.nil? && !Claims.blank?(uri.host)
    rescue URI::InvalidURIError
      false
    end

    # What is wrong with the issuer of a transmitter, +nil+ if nothing: the UriPolicy requires
    # https and an issuer without query or fragment; loopback hosts may use http.
    def self.check_issuer(issuer, allow_insecure_http)
      # the transmitter file builds on this one: UriPolicy is looked up when a configuration is
      # validated
      EasySsf::UriPolicy.new(allow_insecure_http: allow_insecure_http).check_issuer(issuer)
      nil
    rescue EasySsf::UriPolicyError => e
      e.message
    end

    # What is wrong with an endpoint of the transmitter, +nil+ if nothing, per the UriPolicy.
    # +description+ says what the endpoint is, for the message.
    def self.check_endpoint(value, description, allow_insecure_http)
      EasySsf::UriPolicy.new(allow_insecure_http: allow_insecure_http).check_endpoint(value, description)
      nil
    rescue EasySsf::UriPolicyError => e
      e.message
    end
  end
end
