# frozen_string_literal: true

require "logger"
require "rack/builder"
require "easy_ssf/receiver"
require "easy_ssf/rack"

require_relative "resource_server/auth_error"
require_relative "resource_server/access_token"
require_relative "resource_server/access_tokens"
require_relative "resource_server/api"

# A resource server: every request to the API needs an access token of the identity provider.
# The SSF receiver adds the push endpoint and rejects the access tokens of sessions the identity
# provider revoked. The identity provider is both the issuer of the access tokens and the SSF
# transmitter; the defaults fit the Keycloak of <tt>examples-receiver/keycloak</tt>. The port of the Spring
# Boot +example-resource-server+ after the Python example.
#
#   bundle exec bin/resource-server          # PUSH stream of the client example-resource-server
#   bundle exec bin/resource-server --poll   # POLL stream of the client example-poll-receiver
#
# The application contains no SSF code apart from the receiver configuration
# (ResourceServer.receiver_config) and the handler that logs the events (ResourceServer.audit);
# AccessTokens validates the access tokens, which Spring Security does for the Java example. This
# file holds the constants and the functions of the module: the configuration, the receiver and
# the Rack application that serves the push endpoint and the Api. The application registers its
# own stream on startup with the client credentials of its OAuth2 client, the transmitter assigns
# the audience; the defaults are the clients of the realm in <tt>examples-receiver/keycloak</tt>, as in the
# +config.py+ of the Python example and the +application.yaml+ of the Java one.
module ResourceServer
  # The Keycloak realm of <tt>examples-receiver/keycloak</tt>, the issuer of the access tokens and the SSF
  # transmitter.
  DEFAULT_ISSUER = "http://localhost:8080/realms/ssf-demo"

  # How Keycloak in Docker reaches the push endpoint of this application on the Docker host.
  DEFAULT_PUSH_URL = "http://host.docker.internal:8081/ssf/push"

  # The +Authorization+ header the stream is created with; the transmitter sends it with every SET.
  PUSH_AUTHORIZATION_HEADER = "Bearer example-resource-server-push-secret"

  PUSH_CLIENT = %w[example-resource-server example-resource-server-secret].freeze

  POLL_CLIENT = %w[example-poll-receiver example-poll-receiver-secret].freeze

  # Where the application listens by default.
  DEFAULT_LISTEN = ":8081"

  # Where the API leaves the validated AccessToken of a request in the Rack +env+.
  ACCESS_TOKEN_KEY = "resource_server.access_token"

  private_constant :PUSH_CLIENT, :POLL_CLIENT

  class << self
    # The configuration of the receiver (an EasySsf::ReceiverConfig): a stream managed by the
    # receiver that requests +CaepSessionRevoked+, PUSH delivery to DEFAULT_PUSH_URL with the
    # expected authorization header, or with +poll+ a POLL stream of the client
    # +example-poll-receiver+ polled every two seconds; the client credentials grant with the
    # scopes +ssf.read+ and +ssf.manage+; revocations kept for ten minutes, at least the lifetime
    # of an access token. +SSF_TRANSMITTER_ISSUER+, +SSF_TOKEN_URI+, +SSF_CLIENT_ID+,
    # +SSF_CLIENT_SECRET+ and +SSF_PUSH_URL+ override the defaults.
    def receiver_config(poll: false)
      issuer = env("SSF_TRANSMITTER_ISSUER", DEFAULT_ISSUER)
      # the poll profile: a second client, with a POLL stream the application polls
      client_id, client_secret = poll ? POLL_CLIENT : PUSH_CLIENT
      config = EasySsf.default_receiver_config
      config.transmitter_issuer = issuer
      # a transmitter on plain http, as the compose setup is, is accepted for development only
      config.allow_insecure_http = issuer.start_with?("http://")
      config.stream.management = EasySsf::STREAM_MANAGEMENT_RECEIVER
      config.stream.events_requested = ["CaepSessionRevoked"]
      config.stream.description = "example-resource-server"
      # how the transmitter reaches the push endpoint; a transmitter may restrict the push URLs
      # it accepts for a client. The stream is created with this authorization header, the
      # transmitter sends it with every SET
      config.push.delivery_endpoint_url = env("SSF_PUSH_URL", DEFAULT_PUSH_URL)
      config.push.expected_auth_header = PUSH_AUTHORIZATION_HEADER
      config.oauth2 = EasySsf::OAuth2Config.new(
        token_uri: env("SSF_TOKEN_URI", "#{issuer}/protocol/openid-connect/token"),
        client_id: env("SSF_CLIENT_ID", client_id),
        client_secret: env("SSF_CLIENT_SECRET", client_secret),
        scopes: %w[ssf.read ssf.manage]
      )
      # at least the lifetime of an access token (5 minutes in the compose setup)
      config.revocation.ttl = 10 * 60
      if poll
        config.delivery_method = "poll"
        config.stream.description = "example-resource-server (poll)"
        config.poll.interval = 2
      end
      config
    end

    # Where the application logs, a Logger on +$stderr+ at +INFO+ until replaced.
    def logger
      @logger ||= Logger.new($stderr, level: Logger::INFO, progname: "resource_server")
    end

    # Replaces the logger of the application.
    attr_writer :logger

    # The application's own handler, on top of the built-in revocation of access tokens: logs
    # every event of a SET (an EasySsf::EventContext).
    def audit(context)
      context.event_types.each do |event_type|
        subject = context.subject_for(event_type)
        logger.info do
          "Security event event=#{EasySsf::EventTypes.alias_of(event_type)} user=#{subject.sub} " \
            "session=#{subject.session_id} delivery=#{context.delivery_method} " \
            "idempotency_key=#{context.idempotency_key}"
        end
      end
    end

    # The receiver (an EasySsf::Receiver): the push endpoint, the stream at the transmitter, the
    # revocation store and the handler that revokes the access tokens. Not started.
    #
    # +poll+ is the poll profile, a POLL stream of the client +example-poll-receiver+. +config+
    # is the receiver configuration, ResourceServer.receiver_config if +nil+; for tests against
    # another transmitter, as is +http_client+, the Faraday::Connection the receiver calls the
    # transmitter with.
    def receiver(poll: false, config: nil, http_client: nil)
      config = receiver_config(poll: poll) if config.nil?
      EasySsf::Receiver.new(config, handlers: [method(:audit)], http_client: http_client)
    end

    # The Rack application for a receiver: the push endpoint at
    # <tt>easyssf.receiver.push.endpoint-path</tt>, <tt>GET /health</tt>, and the Api, which
    # validates the access tokens with the keys of the receiver's transmitter and rejects the
    # ones the receiver knows to be revoked. Starting and closing the receiver is left to the
    # caller (<tt>bin/resource-server</tt>, the tests).
    def app(receiver)
      transmitter = receiver.transmitters.first
      access_tokens = AccessTokens.new(transmitter.issuer, transmitter.keys)
      reject_revoked = EasySsf::Rack.revocation_guard(receiver) { |env| env[ACCESS_TOKEN_KEY]&.token_claims }
      api = Api.new(access_tokens: access_tokens, reject_revoked: reject_revoked)
      ::Rack::Builder.app do
        # the transmitter authenticates with the Authorization header of its stream and the SET
        # with its signature: the push endpoint sits outside the authentication of the API
        map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) }
        map(EasySsf::Rack::DEFAULT_HEALTH_PATH) { run EasySsf::Rack.health_app(receiver) }
        run api
      end
    end

    private

    # The environment variable, +fallback+ if it is not set or empty.
    def env(name, fallback)
      value = ENV.fetch(name, "")
      value.empty? ? fallback : value
    end
  end
end
