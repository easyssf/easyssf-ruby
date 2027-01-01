# frozen_string_literal: true

module EasySsf
  # Implemented by a SessionTerminator that can take the login out of a session without ending
  # it, for the action +require-authentication+. A terminator that does not respond to
  # +require_authentication+ ends the sessions instead, which is the safe answer of one that
  # cannot: nobody stays logged in who should not.
  module SessionReauthenticator
    # Makes the user of the sessions that belong to the subject log in again, without ending
    # their sessions: the session with the subject's session identifier if it has one, otherwise
    # all sessions of its user, among those of users of the given issuers. What a session holds
    # besides the login stays, a cart or a form that was begun; the next request finds nobody
    # logged in. Returns the number of sessions whose user has to log in again.
    def require_authentication(subject, issuers)
      raise NotImplementedError, "#{self.class.name} does not implement require_authentication(subject, issuers)"
    end
  end
end
