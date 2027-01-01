# frozen_string_literal: true

require "faraday"

module EasySsf
  # Helpers of the receiver, not API.
  module Internal
    # Builds every part of a transmitter from its configuration, as +SsfTransmitterFactory+ does
    # in .NET and +transmitter_builder+ in Rust; the +_build_transmitter+ of the Python Receiver.
    class TransmitterAssembly
      # +config+ is the ReceiverConfig, +client+ the Faraday::Connection the transmitters are
      # called with, +processor+ the Processor the pollers hand their SETs to, +acks+ the
      # PollAckStore, +clock+, +metrics+ and +logger+ the ones of the receiver, +assertions+ its
      # +client_assertion_provider+.
      def initialize(config:, client:, processor:, acks:, clock:, metrics:, logger:, assertions: nil)
        @assertions = assertions
        @config = config
        @client = client
        @processor = processor
        @acks = acks
        @clock = clock
        @metrics = metrics
        @log = logger
      end

      # The Transmitter named +name+ with every part built from +config+, a TransmitterConfig.
      # Nothing is started and the transmitter is not called.
      #
      # Raises ConfigurationError for what the validation of the configuration could not see.
      def build(name, config)
        assemble(name, config)
      rescue ConfigurationError
        raise
      rescue UriPolicyError, ArgumentError => e
        raise ConfigurationError, ["transmitter #{name}: #{e.message}"]
      end

      private

      def assemble(name, config)
        prefix = Internal.config_prefix(name)
        issuer = config.transmitter_issuer.to_s.strip
        described = name == DEFAULT_TRANSMITTER_NAME ? issuer : "'#{name}' (#{issuer})"
        http = @config.http
        calls = {
          policy: UriPolicy.new(allow_insecure_http: config.allow_insecure_http),
          timeout: http.timeout, max_response_size: http.max_response_size,
          retry_options: RetryOptions.from_config(http.retry)
        }
        # the configured headers go with every call, also those for metadata and keys that need no
        # token
        headers = Internal.empty?(config.headers) ? NoAuthorization.new : StaticHeaders.new(config.headers)
        metadata = MetadataResolver.new(issuer, config.transmitter_metadata_url, @client, logger: @log,
                                                                                          authorizer: headers, **calls)
        @log.info do
          "SSF transmitter: metadata is resolved from #{metadata.metadata_urls.map do |url|
            Uris.for_message(url)
          end.join(", ")} transmitter=#{described}"
        end
        if config.allow_insecure_http
          @log.warn do
            "#{prefix}allow-insecure-http is on, the SSF transmitter is used without TLS. For development only " \
              "transmitter=#{described}"
          end
        end

        tokens = token_provider(prefix, config, calls)
        authorizer = Authorizers.new(headers, BearerToken.of(tokens))
        stream = ReceiverStream.new
        push_header = config.push.expected_auth_header
        transmitter = Transmitter.new(
          name: name, issuer: issuer, config: config, metadata: metadata, tokens: tokens, authorizer: authorizer,
          stream_client: StreamClient.new(metadata, @client, authorizer: authorizer, **calls), stream: stream,
          verification: StreamVerification.new(stream.method(:stream_id), logger: @log),
          auto_start_polling: config.poll.auto_startup,
          push_authorization_header: Claims.blank?(push_header) ? nil : push_header.strip,
          subject_issuers: Array(config.subject_issuers).reject { |other| Claims.blank?(other) }.map(&:strip)
        )
        transmitter.keys = jwk_set_source(config, metadata, headers, calls, issuer, prefix)
        transmitter.verifier = JwtVerifier.new(issuer, transmitter.keys,
                                               verifier_options(config, stream, described, prefix))
        transmitter.registrar = registrar(config, transmitter) if config.registers_stream?
        transmitter.poller = poller(config, transmitter, calls) if config.delivery.equal?(DeliveryMethod::POLL)
        transmitter
      end

      # The keys: fetched like the metadata, with the configured headers but no token (the keys
      # are public), retried and redirected per the same configuration.
      def jwk_set_source(config, metadata, headers, calls, issuer, prefix)
        client = @client
        fetch = lambda do |url|
          EasySsf.get_json(client, url, authorizer: headers, accept: JWK_SET_ACCEPT, endpoint: Endpoint::JWKS, **calls)
        end
        location = config.transmitter_jwks_url
        if Internal.empty?(location)
          location = lambda do
            jwks_uri = metadata.resolve.jwks_uri
            if Claims.blank?(jwks_uri)
              raise TransmitterUnavailableError,
                    "the SSF transmitter metadata of #{issuer} has no jwks_uri, configure #{prefix}transmitter-jwks-url"
            end
            jwks_uri
          end
        else
          calls[:policy].check_endpoint(location, "the JWK Set URL")
        end
        HttpJwkSetSource.new(client, location, clock: @clock, timeout: calls[:timeout], fetch: fetch)
      end

      # How the SETs of the transmitter are verified. The audience is the configured one; without
      # one, the audience of the stream once it is registered, and SETs are left unverified
      # (transmitter unavailable) until it is; without a registered stream, any, which the
      # validation allows only with <tt>set-validation.allow-any-audience</tt>.
      def verifier_options(config, stream, described, prefix)
        validation = config.set_validation
        options = {
          clock: @clock, logger: @log, min_rsa_key_size: validation.min_rsa_key_size,
          require_type_header: validation.require_type_header, clock_skew: validation.clock_skew,
          subject_compatibility: config.subject_compatibility, # validated
          accepted_algorithms: config.effective_accepted_algorithms.map { |algorithm| algorithm.to_s.strip },
          policies: Internal.max_age_policies(config, @clock)
        }
        if !Claims.blank?(config.expected_audience)
          options[:expected_audiences] = [config.expected_audience.strip]
        elsif config.registers_stream?
          options[:expected_audiences_provider] =
            stream_audiences(stream, described, prefix, validation.allow_any_audience)
        else
          @log.warn do
            "#{prefix}expected-audience is not set, SETs that the transmitter issued for other receivers are " \
              "accepted as well transmitter=#{described}"
          end
        end
        VerifierOptions.new(**options)
      end

      # The audiences of the stream as the verifier asks for them with every SET.
      def stream_audiences(stream, described, prefix, any_audience)
        lambda do
          if stream.configuration.nil?
            raise TransmitterUnavailableError,
                  "the stream at #{described} is not registered yet, so the audience of SETs cannot be checked"
          end
          audience = stream.audience
          if audience.empty? && !any_audience
            raise RejectedError.new(
              ErrorCode::INVALID_AUDIENCE,
              "The stream at #{described} has no audience (aud), set #{prefix}expected-audience or " \
              "#{prefix}set-validation.allow-any-audience"
            )
          end
          audience
        end
      end

      def token_provider(prefix, config, calls)
        token = config.transmitter_access_token.to_s.strip
        return FixedToken.new(token) unless token.empty?

        oauth2 = config.oauth2
        return NoToken.new if Internal.empty?(oauth2.token_uri)

        options = ClientCredentialsOptions.new(
          policy: calls[:policy], scopes: oauth2.scopes,
          authenticate_with_request_body: oauth2.authenticates_with_request_body?, # validated
          expiry_safety_window: oauth2.expiry_safety_window, additional_parameters: oauth2.additional_parameters,
          timeout: calls[:timeout], max_response_size: calls[:max_response_size], clock: @clock, logger: @log
        )
        client_id = oauth2.client_id&.strip
        case oauth2.authentication_method
        when TLS_CLIENT_AUTH
          # the certificate is the one of the HTTP client, http_client
          ClientCredentialsTokenProvider.with_tls_client_authentication(@client, oauth2.token_uri, client_id,
                                                                        options: options)
        when CLIENT_ASSERTION
          ClientCredentialsTokenProvider.with_client_assertion(
            @client, oauth2.token_uri, client_id, client_assertions(prefix, oauth2), options: options
          )
        when PRIVATE_KEY_JWT then private_key_jwt(prefix, oauth2, client_id, options)
        else
          ClientCredentialsTokenProvider.new(@client, oauth2.token_uri, client_id, oauth2.client_secret,
                                             options: options)
        end
      end

      # Where the client assertion comes from: the configured file or the provider of the receiver.
      def client_assertions(prefix, oauth2)
        file = oauth2.client_assertion.file.to_s.strip
        # the file may appear later, it is read with every token request
        return FileClientAssertionProvider.new(file) unless file.empty?
        return @assertions unless @assertions.nil?

        raise ConfigurationError, [
          "#{prefix}oauth2.client-assertion.file: The file with the client assertion or a " \
          "client_assertion_provider of the receiver is required for " \
          "#{prefix}oauth2.client-authentication-method = client-assertion"
        ]
      end

      def private_key_jwt(prefix, oauth2, client_id, options)
        jwt = oauth2.private_key_jwt
        begin
          # never the value in a message: it may be the key itself
          key = EasySsf.load_private_key(jwt.private_key.to_s, password: jwt.private_key_password)
        rescue SystemCallError => e
          reason = SystemCallError.new(nil, e.errno).message
        rescue IOError, ArgumentError => e
          reason = e.message
        end
        if key.nil?
          raise ConfigurationError,
                ["#{prefix}oauth2.private-key-jwt.private-key: The private key could not be read: #{reason}"]
        end

        certificate = certificate_of(prefix, jwt)
        options = options.with(client_assertion_algorithm: jwt.algorithm, client_assertion_audience: jwt.audience)
        begin
          ClientCredentialsTokenProvider.with_private_key_jwt(@client, oauth2.token_uri, client_id, key,
                                                              key_id: jwt.key_id, certificate: certificate,
                                                              options: options)
        rescue ArgumentError => e
          raise ConfigurationError, ["#{prefix}oauth2.private-key-jwt: #{e.message}"]
        end
      end

      # The certificate of the client assertion, +nil+ if none is configured.
      def certificate_of(prefix, jwt)
        return nil if Claims.blank?(jwt.certificate)

        EasySsf.load_certificate(jwt.certificate)
      rescue SystemCallError => e
        reason = SystemCallError.new(nil, e.errno).message
        raise ConfigurationError,
              ["#{prefix}oauth2.private-key-jwt.certificate: The certificate could not be read: #{reason}"]
      rescue IOError, ArgumentError => e
        raise ConfigurationError,
              ["#{prefix}oauth2.private-key-jwt.certificate: The certificate could not be read: #{e.message}"]
      end

      def registrar(config, transmitter)
        if config.stream.management.to_s == STREAM_MANAGEMENT_RECEIVER
          return StreamRegistrar.for_managed_stream(
            transmitter.stream_client, transmitter.stream, desired_stream(config),
            delete_on_shutdown: config.stream.delete_on_shutdown, logger: @log
          )
        end
        StreamRegistrar.for_existing_stream(transmitter.stream_client, transmitter.stream, config.stream.id.strip,
                                            logger: @log)
      end

      # The stream the receiver wants at the transmitter, from its configuration. The name of an
      # event family among the events stands for all its event types (EventTypes.resolve_all).
      def desired_stream(config)
        events = config.stream.events_requested
        description = config.stream.description
        if config.delivery.equal?(DeliveryMethod::POLL)
          return StreamRequest.poll(events_requested: events, description: description)
        end

        StreamRequest.push(
          config.push.delivery_endpoint_url, # validated
          authorization_header: config.push.expected_auth_header&.strip, events_requested: events,
          description: description
        )
      end

      def poller(config, transmitter, calls)
        options = PollerOptions.from_config(config.poll).with(
          ack_store: @acks, metrics: @metrics, transmitter: transmitter.issuer, timeout: calls[:timeout],
          max_response_size: calls[:max_response_size], policy: calls[:policy], clock: @clock, logger: @log
        )
        endpoint = if Internal.empty?(config.poll.endpoint_url)
                     transmitter.stream.method(:poll_endpoint_url)
                   else
                     EasySsf.fixed_poll_endpoint(config.poll.endpoint_url)
                   end
        Poller.new(@client, transmitter.authorizer, endpoint, @processor, options: options)
      end
    end

    # A connection that sends through +client+ with the +User-Agent+ header set to +user_agent+
    # on every request that has none of its own.
    def self.with_user_agent(client, user_agent)
      Faraday.new(headers: { "User-Agent" => user_agent }) { |faraday| faraday.adapter ThroughConnection, client }
    end

    # The connection of a receiver that was given none: the default adapter, no middleware.
    def self.default_http_client
      Faraday.new { |faraday| faraday.adapter Faraday.default_adapter }
    end

    # The value if it has entries, +nil+ otherwise: an empty list of the configuration stands for
    # the default of the component that takes it.
    def self.non_empty(values)
      values.nil? || values.empty? ? nil : values
    end
  end
end
