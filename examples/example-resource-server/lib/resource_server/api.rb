# frozen_string_literal: true

require "json"
require "sinatra/base"

# The application: the receiver, the API on Sinatra, and the Rack application that serves both.
module ResourceServer
  # The API: everything below <tt>/api</tt> needs an access token of the identity provider whose
  # session was not revoked. Without one the answer is 401 with a +WWW-Authenticate+ challenge
  # (RFC 6750, section 3): a bare +Bearer+ without a bearer token, +invalid_token+ with the reason
  # for one that is not acceptable or was revoked.
  class Api < Sinatra::Base
    # the API is called by clients with a bearer token under whatever name the host has; without
    # this Sinatra answers 403 to hosts other than localhost in the development environment
    set :host_authorization, { permitted_hosts: [] }
    # errors as status codes, not as the HTML pages and stack traces of the development environment
    set :show_exceptions, false
    set :dump_errors, false
    set :default_content_type, "application/json"

    # +access_tokens+ validates the access tokens (an AccessTokens), +reject_revoked+ is the
    # guard of EasySsf::Rack.revocation_guard.
    def initialize(app = nil, access_tokens:, reject_revoked:)
      super(app)
      @access_tokens = access_tokens
      @reject_revoked = reject_revoked
    end

    before "/api/*" do
      env[ACCESS_TOKEN_KEY] = require_access_token
      # the token is valid; the receiver says whether its session or user was revoked since
      rejected = @reject_revoked.call(env)
      halt(*rejected) unless rejected.nil?
    end

    # The user of the access token, as the Java example shows it.
    get "/api/me" do
      token = env[ACCESS_TOKEN_KEY]
      JSON.generate(
        "username" => token.string("preferred_username"),
        "subject" => token.string("sub"),
        "sessionId" => token.string("sid"),
        "tokenIssuedAt" => token.time("iat")&.iso8601,
        "tokenExpiresAt" => token.time("exp")&.iso8601
      )
    end

    error EasySsf::TransmitterUnavailableError do |error|
      # the keys of the issuer cannot be fetched: the token can be neither accepted nor rejected
      ResourceServer.logger.warn { "Could not validate an access token: #{error.message}" }
      halt 503, JSON.generate("error" => "the identity provider is not reachable")
    end

    private

    # The validated AccessToken of the request's +Authorization+ header; halts with 401 and the
    # challenge otherwise.
    def require_access_token
      token = env["HTTP_AUTHORIZATION"].to_s[/\ABearer +(\S+)\s*\z/i, 1]
      halt 401, { "www-authenticate" => "Bearer" }, "" if token.nil?

      @access_tokens.validate(token)
    rescue AuthError => e
      description = e.message.tr('"', "'")
      halt 401, { "www-authenticate" => %(Bearer error="invalid_token", error_description="#{description}") },
           JSON.generate("error" => "invalid_token", "error_description" => e.message)
    end
  end
end
