# frozen_string_literal: true

require "json"
require "logger"
require "rack/builder"
require "sinatra/base"
require "easyssf/receiver"
require "easyssf/receiver/rack"
require_relative "auth"
require_relative "config"

# The application: the receiver, the API on Sinatra, and the Rack application that serves both.
module ResourceServer
  # Where the application listens by default.
  DEFAULT_LISTEN = ":8081"
  # Where the API leaves the validated AccessToken of a request in the Rack +env+.
  ACCESS_TOKEN_KEY = "resource_server.access_token"

  class << self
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
  end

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
