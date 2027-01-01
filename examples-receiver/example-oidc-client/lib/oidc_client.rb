# frozen_string_literal: true

# A web application that logs users in with Keycloak: the Ruby port of the Spring Boot
# example-oidc-client and of the oidc-client example of the Go port. The SSF receiver adds the
# push endpoint and ends the local session of a user when Keycloak reports that their session was
# revoked or their credentials changed. Keycloak is both the identity provider and the SSF
# transmitter.
#
# The application contains no SSF code apart from the receiver configuration
# (OidcClient::Config#receiver_config), the three lines that mount the receiver
# (OidcClient.build) and the session store, which is a EasySsf::SessionTerminator
# (OidcClient::Sessions). OidcClient::Oidc is the login, which Spring Security does for the Java
# example.

require "logger"
require "rack"
require "easy_ssf/receiver"
require "easy_ssf/rack"

require_relative "oidc_client/config"
require_relative "oidc_client/logged_in_user"
require_relative "oidc_client/login_state"
require_relative "oidc_client/oidc"
require_relative "oidc_client/session"
require_relative "oidc_client/sessions"
require_relative "oidc_client/revocation_check"
require_relative "oidc_client/app"
require_relative "oidc_client/application"

# The example application; OidcClient.build assembles it.
module OidcClient
  # Assembles the application from its Config: the receiver with the session store as its
  # session terminator, and the Rack application with the push endpoint, the health of the
  # receiver and the pages. Nothing is started and Keycloak is not called: start the receiver
  # (EasySsf::Receiver#start) where the server runs.
  #
  # +receiver_config+ replaces the receiver configuration of +config+ and +http_client+ (a
  # <tt>Faraday::Connection</tt>) the connections to Keycloak, both for tests against the
  # +TestTransmitter+ of +easyssf-test+. +logger+ is EasySsf.logger by default.
  def self.build(config, receiver_config: nil, http_client: nil, logger: nil)
    logger ||= EasySsf.logger
    sessions = Sessions.new
    receiver = EasySsf::Receiver.new(
      receiver_config || config.receiver_config,
      # ends the local sessions of the subject as the event arrives
      session_terminator: sessions, http_client: http_client, logger: logger
    )
    oidc = Oidc.new(issuer: config.issuer, client_id: config.client_id, client_secret: config.client_secret,
                    redirect_uri: config.redirect_uri, http_client: http_client)
    pages = App.new(sessions: sessions, oidc: oidc, config: config, logger: logger)
    rack_app = Rack::Builder.app do
      # the push endpoint Keycloak delivers to, at easyssf.receiver.push.endpoint-path: outside
      # the login of the application, the transmitter authenticates with its Authorization header
      map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) }
      map("/health") { run EasySsf::Rack.health_app(receiver) }
      map("/") do
        # flushes a session whose user or Keycloak session an event revoked after the login
        use RevocationCheck, sessions: sessions, store: receiver.token_revocation_store
        run pages
      end
    end
    Application.new(rack_app: rack_app, receiver: receiver, sessions: sessions, oidc: oidc)
  end
end
