# frozen_string_literal: true

module OidcClient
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
    # the event arrives, and returns how many. EasySsf.subject_matches_within? compares the subject
    # with the claims of the ID token the user logged in with: the +sid+ for a session, +iss+ and
    # +sub+ (or +email+) for a user, among the sessions of users of the +issuers+ the transmitter
    # of the event is responsible for: a subject that names no issuer, an email address for
    # instance, does not end the session of a user of another identity provider.
    def terminate_sessions(subject, issuers)
      @lock.synchronize do
        before = @sessions.size
        @sessions.delete_if do |_id, session|
          user = session.user
          !user.nil? &&
            EasySsf.subject_matches_within?(subject, user.claims, name: user.username, issuers: issuers)
        end
        before - @sessions.size
      end
    end

    def inspect
      "#<#{self.class.name} size=#{size}>"
    end
  end
end
