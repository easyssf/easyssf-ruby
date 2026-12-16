# frozen_string_literal: true

require "securerandom"

module OidcClient
  # One local session.
  class Session
    # The id in the cookie.
    attr_reader :id
    # The token the logout form has to carry.
    attr_reader :csrf
    # The logged-in user (a LoggedInUser), +nil+ before the login.
    attr_reader :user
    # When the login completed (a Time), for the revocation check; +nil+ before the login.
    attr_reader :logged_in_at
    # The LoginState while a login is in progress, +nil+ otherwise.
    attr_accessor :login

    # A session without a user, with a random id and CSRF token.
    def initialize
      @id = SecureRandom.hex(16)
      @csrf = SecureRandom.hex(16)
      @user = nil
      @logged_in_at = nil
      @login = nil
    end

    # Records the login under a fresh id; called by Sessions#log_in.
    def log_in(user, at)
      @id = SecureRandom.hex(16)
      @user = user
      @logged_in_at = at
      @login = nil
    end

    def inspect
      "#<#{self.class.name} user=#{@user&.username.inspect} sid=#{@user&.sid.inspect}>"
    end
  end

  # The local sessions of the application, in memory, keyed by the id in the session cookie:
  # what the session store of a framework would be (a table, Redis). An application keeps
  # whatever it keeps per session; this one keeps the logged-in user with the claims of the ID
  # token, which the receiver matches the subjects of events against.
  #
  # The store is the EasySsf::SessionTerminator of the receiver. Safe for concurrent use: a
  # Mutex guards the sessions, as requests and SETs arrive on the threads of the server.
  class Sessions
    include EasySsf::SessionTerminator

    # The name of the session cookie.
    COOKIE = "SESSION"
    # The attributes of the session cookie. Not +secure+: the example runs on plain
    # http://localhost.
    COOKIE_OPTIONS = { path: "/", httponly: true, same_site: :lax }.freeze

    # An empty session store.
    def initialize
      @lock = Mutex.new
      @sessions = {}
    end

    # The Session with the given id (the value of the cookie), +nil+ if there is none.
    def find(id)
      return nil if id.nil?

      @lock.synchronize { @sessions[id] }
    end

    # Starts a session; the caller sets its cookie.
    def start
      session = Session.new
      @lock.synchronize { @sessions[session.id] = session }
      session
    end

    # Records the login of the user in the session and gives it a fresh id, as frameworks do
    # after a login; the caller sets the cookie again.
    def log_in(session, user, at: Time.now.utc)
      @lock.synchronize do
        @sessions.delete(session.id)
        session.log_in(user, at)
        @sessions[session.id] = session
      end
      session
    end

    # Ends the session; the caller clears its cookie.
    def delete(session)
      @lock.synchronize { @sessions.delete(session.id) }
      nil
    end

    # The number of sessions.
    def size
      @lock.synchronize { @sessions.size }
    end

    # EasySsf::SessionTerminator: ends the sessions whose user the subject of the event names, as
    # the event arrives, and returns how many. EasySsf.subject_matches? compares the subject with
    # the claims of the ID token the user logged in with: the +sid+ for a session, +iss+ and
    # +sub+ (or +email+) for a user.
    def terminate_sessions(subject)
      @lock.synchronize do
        before = @sessions.size
        @sessions.delete_if do |_id, session|
          user = session.user
          !user.nil? && EasySsf.subject_matches?(subject, user.claims, name: user.username)
        end
        before - @sessions.size
      end
    end

    def inspect
      "#<#{self.class.name} size=#{size}>"
    end
  end

  # A Rack middleware that ends a session whose user or Keycloak session an event revoked after
  # the login, on its next request: the request goes on without a session, to the login. For a
  # session store the receiver cannot reach otherwise, one that cannot be searched by user, say.
  # Both the terminator and this check are in place here, to show both; one suffices.
  class RevocationCheck
    # +app+ is the application behind the check, +sessions+ the Sessions and +store+ the
    # EasySsf::TokenRevocationStore of the receiver (EasySsf::Receiver#token_revocation_store).
    def initialize(app, sessions:, store:)
      @app = app
      @sessions = sessions
      @store = store
    end

    # Ends the session of the request if it was revoked, then calls the application. A store
    # that fails raises: a revoked session must not pass because the store cannot answer.
    def call(env)
      session = @sessions.find(Rack::Request.new(env).cookies[Sessions::COOKIE])
      user = session&.user
      unless user.nil?
        # a session is checked like an access token: by issuer, subject, session and the time it
        # was established
        claims = EasySsf::TokenClaims.new(issuer: user.issuer, subject: user.subject, session_id: user.sid,
                                          issued_at: session.logged_in_at)
        @sessions.delete(session) if EasySsf.revoked?(@store, claims)
      end
      @app.call(env)
    end
  end
end
