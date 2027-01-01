# frozen_string_literal: true

# For a Rack server started by hand, in one process: bundle exec puma --port 8082
# (bin/oidc-client does the same with the --listen flag of the other ports).

require "bundler/setup"
require_relative "lib/oidc_client"

EasySsf.logger = Logger.new($stderr, level: Logger::DEBUG)
application = OidcClient.build(OidcClient::Config.from_env)
# registers the stream at Keycloak in the background, closes the receiver when the process exits
EasySsf::Rack.start(application.receiver)
run application.rack_app
