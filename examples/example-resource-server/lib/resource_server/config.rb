# frozen_string_literal: true

require "easyssf/receiver"

# The receiver configuration of the example: the application registers its own stream on startup
# with the client credentials of its OAuth2 client, the transmitter assigns the audience. The
# defaults are the clients of the realm in <tt>examples/keycloak</tt>; the +config.py+ of the
# Python example and the +application.yaml+ of the Java one.
module ResourceServer
  # The Keycloak realm of <tt>examples/keycloak</tt>, the issuer of the access tokens and the SSF
  # transmitter.
  DEFAULT_ISSUER = "http://localhost:8080/realms/ssf-demo"
  # How Keycloak in Docker reaches the push endpoint of this application on the Docker host.
  DEFAULT_PUSH_URL = "http://host.docker.internal:8081/ssf/push"
  # The +Authorization+ header the stream is created with; the transmitter sends it with every SET.
  PUSH_AUTHORIZATION_HEADER = "Bearer example-resource-server-push-secret"

  PUSH_CLIENT = %w[example-resource-server example-resource-server-secret].freeze
  POLL_CLIENT = %w[example-poll-receiver example-poll-receiver-secret].freeze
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

    private

    # The environment variable, +fallback+ if it is not set or empty.
    def env(name, fallback)
      value = ENV.fetch(name, "")
      value.empty? ? fallback : value
    end
  end
end
