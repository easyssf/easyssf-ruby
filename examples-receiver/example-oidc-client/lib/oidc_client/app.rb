# frozen_string_literal: true

require "json"
require "time"
require "sinatra/base"

module OidcClient
  # The pages of the application, on Sinatra: the home page for a logged-in user, the login with
  # Keycloak, the session check of the page and the logout. There is no SSF in here: a session
  # the receiver ended is simply not there on the next request.
  class App < Sinatra::Base
    set :views, File.expand_path("../../views", __dir__)
    # the application has pages of its own for what goes wrong
    set :show_exceptions, false
    # Sinatra only answers to localhost in development; the application is reached under the
    # host of BASE_URL
    set :host_authorization, { permitted_hosts: [] }

    # +sessions+ is the session store (Sessions), +oidc+ the login (Oidc), +config+ the Config
    # and +logger+ where the application logs.
    def initialize(app = nil, sessions:, oidc:, config:, logger:)
      super(app)
      @sessions = sessions
      @oidc = oidc
      @config = config
      @log = logger
    end

    helpers do
      # HTML escaped text.
      def h(text)
        Rack::Utils.escape_html(text.to_s)
      end

      # The session of the request, +nil+ if it has none (any more).
      def current_session
        @sessions.find(request.cookies[Sessions::COOKIE])
      end

      def session_cookie(session)
        response.set_cookie(Sessions::COOKIE, value: session.id, **Sessions::COOKIE_OPTIONS)
      end

      # The page of a failed login: 502 if Keycloak could not be reached, 401 otherwise. The
      # reason is in the log as well.
      def login_failed(error)
        @log.warn { "Login with Keycloak failed: #{error.message}" }
        status error.is_a?(Oidc::ProviderError) ? 502 : 401
        erb :login_failed, locals: { reason: error.message }
      end
    end

    # The page, for a logged-in user; the login otherwise.
    get "/" do
      session = current_session
      redirect "/login" if session&.user.nil?

      erb :home, locals: { session: session, user: session.user, account_console: @config.account_console }
    end

    # Starts the login: remembers state, nonce and PKCE verifier in the session and sends the
    # browser to Keycloak.
    get "/login" do
      session = current_session || @sessions.start
      session_cookie(session)
      authorization_url, session.login = @oidc.start_login
      redirect authorization_url
    rescue Oidc::LoginError => e
      login_failed(e)
    end

    # The redirect URI: exchanges the code, validates the ID token and records the login in the
    # session.
    get CALLBACK_PATH do
      session = current_session
      redirect "/login" if session.nil?

      # the state is good for one callback
      login = session.login
      session.login = nil
      user = @oidc.finish_login(login, params)
      # a fresh session id for the logged-in session
      session_cookie(@sessions.log_in(session, user))
      @log.info { "Logged in user=#{user.username} subject=#{user.subject} sid=#{user.sid}" }
      redirect "/"
    rescue Oidc::LoginError => e
      login_failed(e)
    end

    # Lets the page find out whether its local session still exists. The check does not call
    # Keycloak: the receiver ends the local session when Keycloak reports the end of the Keycloak
    # session, so the request either arrives in the session (200) or without one (401).
    get "/auth/check" do
      cache_control :no_store
      session = current_session
      halt 401 if session&.user.nil?

      content_type :json
      JSON.generate({ "user" => session.user.username, "sid" => session.user.sid, "localSession" => session.id,
                      "checkedAt" => Time.now.utc.iso8601 })
    end

    # Logs the user out of the application and of Keycloak (RP-initiated logout).
    post "/logout" do
      session = current_session
      halt 403 if session.nil? || !Rack::Utils.secure_compare(session.csrf, params["_csrf"].to_s)

      user = session.user
      @sessions.delete(session)
      response.delete_cookie(Sessions::COOKIE, path: "/")
      redirect "/" if user.nil?

      @log.info { "Logged out, ending the Keycloak session as well user=#{user.username}" }
      redirect logout_url_for(user) || "/"
    end

    private

    def logout_url_for(user)
      @oidc.logout_url(user, "#{@config.base_url}/")
    rescue Oidc::ProviderError => e
      @log.warn { "Could not log out of Keycloak: #{e.message}" }
      nil
    end
  end
end
