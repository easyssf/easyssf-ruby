# frozen_string_literal: true

require "uri"

module EasySsf
  # The name of the transmitter configured at <tt>easyssf.receiver</tt>.
  DEFAULT_TRANSMITTER_NAME = "default"

  # The settings of one transmitter.
  class TransmitterConfig < Internal::ConfigSection
    # The JWS algorithms a receiver can be configured to accept, the asymmetric ones.
    SUPPORTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
    # EasySsf::DEFAULT_ACCEPTED_ALGORITHMS, which is defined with the verifier.
    DEFAULT_ACCEPTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES384 ES512].freeze
    private_constant :SUPPORTED_ALGORITHMS, :DEFAULT_ACCEPTED_ALGORITHMS

    # The issuer of the transmitter, the +iss+ claim of its SETs. Required.
    setting :transmitter_issuer, :string
    # Where the transmitter publishes its metadata, if not at the locations derived from the issuer.
    setting :transmitter_metadata_url, :string
    # Where the transmitter publishes its keys, if not in its metadata.
    setting :transmitter_jwks_url, :string
    # Accepts +http+ for the issuer and the endpoints on hosts other than loopback. For
    # development only.
    setting :allow_insecure_http, :boolean, false
    # Issuers the transmitter is responsible for besides its own: its events only take effect on
    # the sessions and access tokens of users of these issuers. To set when the transmitter is not
    # the identity provider that issues the tokens.
    setting :subject_issuers, :strings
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

    # The accepted algorithms, the DEFAULT_ACCEPTED_ALGORITHMS while none are configured.
    def effective_accepted_algorithms
      algorithms = Array(set_validation.accepted_algorithms)
      algorithms.empty? ? DEFAULT_ACCEPTED_ALGORITHMS.dup : algorithms.dup
    end

    # Checks the settings of the transmitter named +name+. Returns what is wrong, one String per
    # failure, each prefixed with the key of the setting; empty if the settings are usable. Pure.
    #
    # +event_aliases+ and +event_families+ are the ones the receiver is configured with, which
    # are not registered yet when the configuration is validated.
    def validate(name = DEFAULT_TRANSMITTER_NAME, event_aliases = nil, event_families = nil)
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
      validate_event_names(prefix, failures, event_aliases || {}, event_families || {})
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

    # The names of events in the settings must name something: a limit or a request for nothing
    # would go unnoticed.
    def validate_event_names(prefix, failures, event_aliases, event_families)
      if set_validation.max_age.negative?
        failures << "#{prefix}set-validation.max-age: must not be negative, 0 for any age"
      end
      set_validation.event_max_age.each do |name, max_age|
        key = "#{prefix}set-validation.event-max-age.#{name}: "
        failures << "#{key}must be positive" unless max_age.positive?
        next if Internal.names_events?(name, event_aliases, event_families)

        # a limit for nothing, without anybody noticing
        failures << "#{key}is no event type: not the URI of one, no alias, no family (caep, risc, scim, ssf or a " \
                    "registered one) and not what URIs start with, which begins with a scheme and ends in / or :"
      end
      stream.events_requested.each do |requested|
        if !Internal.names_events_requested?(requested, event_aliases, event_families)
          # a misspelled alias would be asked of the transmitter as an event type that is no URI
          # (RFC 8417, section 2.2)
          failures << "#{prefix}stream.events-requested: #{requested.inspect} is no event type: neither the URI " \
                      "of one, nor an alias, nor a family"
        elsif !Internal.event_types?(requested, event_aliases, event_families)
          failures << "#{prefix}stream.events-requested: the event family #{requested} has no event types that " \
                      "are known by name, name them with the family (event-families.<name>.event-types)"
        end
      end
    end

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
      method = oauth2.authentication_method
      if method.nil?
        failures << "#{prefix}oauth2.client-authentication-method: must be client_secret_basic, " \
                    "client_secret_post, private-key-jwt, client-assertion or tls-client-auth"
      end
      [
        ["oauth2.token-uri", oauth2.token_uri],
        ["poll.endpoint-url", poll.endpoint_url],
        ["push.delivery-endpoint-url", push.delivery_endpoint_url]
      ].each do |key, value|
        next if Internal.empty?(value) || Internal.absolute_uri?(value)

        failures << "#{prefix}#{key}: must be an absolute URI with a host: #{Uris.for_message(value)}"
      end
      return unless Claims.blank?(transmitter_access_token) && !Internal.empty?(oauth2.token_uri) && !method.nil?

      validate_client_authentication(prefix, method, failures)
    end

    def validate_client_authentication(prefix, method, failures)
      # RFC 8705, section 2: the certificate of the HTTP client authenticates; RFC 7523, section
      # 2.2: a JWT does, which may tell the client as well. No secret in either case.
      needs_id = method != CLIENT_ASSERTION
      needs_secret = [CLIENT_SECRET_BASIC, CLIENT_SECRET_POST].include?(method)
      if (needs_id && Claims.blank?(oauth2.client_id)) || (needs_secret && Claims.blank?(oauth2.client_secret))
        failures <<
          "#{prefix}oauth2.client-id: #{prefix}oauth2.client-id and #{prefix}oauth2.client-secret are required to " \
          "obtain access tokens from #{prefix}oauth2.token-uri (no secret with " \
          "#{prefix}oauth2.client-authentication-method = tls-client-auth, private-key-jwt or client-assertion)"
      end
      return unless method == PRIVATE_KEY_JWT

      if Claims.blank?(oauth2.private_key_jwt.private_key)
        failures <<
          "#{prefix}oauth2.private-key-jwt.private-key: The private key to sign the client assertion with is " \
          "required for #{prefix}oauth2.client-authentication-method = private-key-jwt"
      end
      algorithm = oauth2.private_key_jwt.algorithm.to_s.strip
      return if algorithm.empty? || SUPPORTED_ALGORITHMS.include?(algorithm)

      failures << "#{prefix}oauth2.private-key-jwt.algorithm: Not an RSA or ECDSA signature algorithm: #{algorithm}"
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

  # The defaults of a transmitter, the ones of the Java starter.
  def self.default_transmitter_config
    TransmitterConfig.new
  end

  # Helpers of the receiver, not API.
  module Internal
    # Whether a name of a configuration is the name of a family, one of the configuration
    # included, which is not registered yet when the configuration is validated.
    def self.names_family?(name, event_families)
      return false unless name.is_a?(String)

      folded = fold(name)
      !EventFamily.named(name).nil? || event_families.each_key.any? { |family| fold(family.to_s) == folded }
    end

    # Whether a name is an event type by URI or by alias in any case, an alias of the
    # configuration included.
    def self.names_event_type?(name, event_aliases)
      return false unless name.is_a?(String)
      return true unless EventTypes.resolve_name(name).nil?

      event_aliases.each_key.one? { |known| known.to_s.downcase == name.downcase }
    end

    # Whether what +events-requested+ names is an event type by URI or by alias in any case, or
    # a family, those of the configuration included.
    def self.names_events_requested?(name, event_aliases, event_families)
      names_family?(name, event_families) || names_event_type?(name, event_aliases)
    end

    # Whether a key of +event-max-age+ names something: a family, what URIs start with, or an
    # event type by URI or by alias in any case, an alias of the configuration included.
    def self.names_events?(name, event_aliases, event_families)
      return true if names_family?(name, event_families)
      # what URIs start with begins with a scheme: foo/ is the start of no event type
      return starts_a_uri?(name) if name.to_s.end_with?("/", ":")

      names_event_type?(name, event_aliases)
    end

    # Whether what +events-requested+ names is something to ask for: anything but a family
    # without event types known by name, of the configuration, which is not registered yet when
    # the configuration is validated, or registered.
    def self.event_types?(name, event_aliases, event_families)
      folded = fold(name)
      configured = event_families.select { |family, _| fold(family.to_s) == folded }
      configured.each_value do |family|
        namespace = family.is_a?(EventFamilySettings) ? family.namespace : family
        return true if event_aliases.each_value.any? { |uri| uri.start_with?(namespace.to_s) }
      end
      registered = EventFamily.named(name)
      return !EventTypes.of_family(registered).empty? unless registered.nil?

      configured.empty?
    end
  end
end
