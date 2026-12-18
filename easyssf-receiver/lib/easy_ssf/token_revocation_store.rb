# frozen_string_literal: true

module EasySsf
  # Remembers which sessions and subjects were revoked, so that their access tokens can be
  # rejected. Implement it on top of a shared store to share revocations between the instances of
  # a resource server, since a SET is pushed to only one of them.
  #
  # Sessions and subjects are scoped to the issuer of their tokens: a subject +alice+ of one
  # issuer is not the subject +alice+ of another. Events name that issuer in an +iss_sub+
  # identifier; for identifiers without one, the transmitter that sent the event is taken to be
  # the issuer.
  #
  # Revocations only need to be kept for as long as an access token issued before the revocation
  # can still be valid, i.e. for the maximum access token lifetime. A failure of the store raises.
  #
  # The module documents the duck type; an implementation has to be safe for concurrent use.
  module TokenRevocationStore
    # Revokes all access tokens bound to the given session (the +sid+ claim).
    def revoke_session(issuer, session_id)
      raise NotImplementedError, "#{self.class.name} does not implement revoke_session(issuer, session_id)"
    end

    # Revokes all access tokens of the given subject (the +sub+ claim) that were issued at or
    # before +revoked_at+ (a Time).
    def revoke_subject(issuer, subject, revoked_at)
      raise NotImplementedError, "#{self.class.name} does not implement revoke_subject(issuer, subject, revoked_at)"
    end

    # Whether the session was revoked.
    def session_revoked?(issuer, session_id)
      raise NotImplementedError, "#{self.class.name} does not implement session_revoked?(issuer, session_id)"
    end

    # The time up to which the tokens of the given subject are revoked (a Time): the time of the
    # most recent revocation, +nil+ if the subject is not revoked.
    def subject_revoked_at(issuer, subject)
      raise NotImplementedError, "#{self.class.name} does not implement subject_revoked_at(issuer, subject)"
    end
  end
end
