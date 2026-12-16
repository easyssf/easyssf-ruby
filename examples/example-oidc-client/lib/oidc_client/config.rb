# frozen_string_literal: true

module OidcClient
  # The path of the redirect URI of the login, the one Spring Security uses for a registration
  # named +keycloak+; it is among the redirect URIs of the client in the realm.
  CALLBACK_PATH = "/login/oauth2/code/keycloak"

  # The configuration of the application: the settings of +application.yaml+ of the Java example,
  # with the same environment variables and defaults.
  #
  # +issuer+:: the Keycloak realm, identity provider and SSF transmitter (+KEYCLOAK_ISSUER+).
  # +client_id+:: the client the application logs users in with; its service account manages the stream.
  # +client_secret+:: the secret of the client (+KEYCLOAK_CLIENT_SECRET+).
  # +base_url+:: where browsers reach the application, without a trailing slash (+BASE_URL+).
  # +push_url+:: how Keycloak (in Docker) reaches the push endpoint (+SSF_PUSH_URL+); it must be
  #              allowed by <tt>ssf.validPushUrls</tt> of the client.
  # +push_auth_header+:: the +Authorization+ header the stream is created with; Keycloak sends it
  #                      with every SET.
  Config = Data.define(:issuer, :client_id, :client_secret, :base_url, :push_url, :push_auth_header) do
    # The configuration from the environment (+ENV+ or any Hash), the defaults of the +ssf-demo+
    # realm where a variable is not set or empty.
    def self.from_env(env = ENV)
      value = ->(name, fallback) { env[name].to_s.empty? ? fallback : env[name] }
      new(
        issuer: value.call("KEYCLOAK_ISSUER", "http://localhost:8080/realms/ssf-demo"),
        client_secret: value.call("KEYCLOAK_CLIENT_SECRET", "example-oidc-client-secret"),
        base_url: value.call("BASE_URL", "http://localhost:8082"),
        push_url: value.call("SSF_PUSH_URL", "http://host.docker.internal:8082/ssf/push")
      )
    end

    def initialize(issuer:, client_secret:, base_url:, push_url:, client_id: "example-oidc-client",
                   push_auth_header: "Bearer example-oidc-client-push-secret")
      super(issuer: issuer, client_id: client_id, client_secret: client_secret,
            base_url: base_url.delete_suffix("/"), push_url: push_url, push_auth_header: push_auth_header)
    end

    # The redirect URI of the login, as registered for the client.
    def redirect_uri
      "#{base_url}#{CALLBACK_PATH}"
    end

    # The account console of the realm, where a user ends sessions and changes the password.
    def account_console
      "#{issuer.delete_suffix("/")}/account"
    end

    # The configuration of the receiver, the +easyssf.receiver+ section of the Java example.
    def receiver_config
      EasySsf::ReceiverConfig.from_hash(
        {
          # Keycloak is both the identity provider and the SSF transmitter
          "transmitter-issuer" => issuer,
          # the Keycloak of the compose setup speaks http
          "allow-insecure-http" => true,
          # the application registers its own PUSH stream on startup, Keycloak assigns the audience
          "stream" => {
            "management" => "receiver",
            "events-requested" => %w[CaepSessionRevoked CaepCredentialChange],
            "description" => client_id
          },
          "push" => {
            "endpoint-path" => "/ssf/push",
            "delivery-endpoint-url" => push_url,
            "expected-auth-header" => push_auth_header
          },
          # the service account of the client manages the stream
          "oauth2" => {
            "token-uri" => "#{issuer}/protocol/openid-connect/token",
            "client-id" => client_id,
            "client-secret" => client_secret,
            "scopes" => %w[ssf.read ssf.manage]
          },
          # which events end local sessions (these are the defaults): the session named by the
          # event, or all sessions of the user if it names none; and all sessions of the user
          "session-termination" => {
            "session-event-types" => ["CaepSessionRevoked"],
            "user-event-types" => ["CaepCredentialChange"]
          },
          # the revocations RevocationCheck asks for; their TTL (14 days) has to cover the
          # lifetime of the local sessions
          "revocation" => { "user-event-types" => ["CaepCredentialChange"], "ttl" => "336h" }
        }
      )
    end

    # Without the secrets.
    def inspect
      "#<#{self.class.name} issuer=#{issuer.inspect} client_id=#{client_id.inspect} base_url=#{base_url.inspect} " \
        "push_url=#{push_url.inspect}>"
    end
  end
end
