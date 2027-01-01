# frozen_string_literal: true

module OidcClient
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
