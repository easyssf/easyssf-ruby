# frozen_string_literal: true

module OidcClient
  # The parts of the application: the Rack application to serve (+rack_app+), the
  # EasySsf::Receiver to start and close with the server (+receiver+), the session store
  # (+sessions+, a Sessions) and the login (+oidc+, an Oidc).
  Application = Data.define(:rack_app, :receiver, :sessions, :oidc)
end
