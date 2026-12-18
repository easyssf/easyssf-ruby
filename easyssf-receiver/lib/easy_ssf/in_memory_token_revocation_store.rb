# frozen_string_literal: true

module EasySsf
  # A TokenRevocationStore that keeps revocations in memory for a fixed time. Its content is lost
  # on restart and not shared between instances.
  #
  # Safe for concurrent use: a Mutex guards the revocations, every method is atomic.
  class InMemoryTokenRevocationStore
    include TokenRevocationStore

    # A revoked subject: up to when its tokens are revoked and when the revocation expires.
    SubjectRevocation = Struct.new(:revoked_at, :expires_at)
    private_constant :SubjectRevocation

    # +ttl+ is how long a revocation is kept in seconds, the maximum lifetime of an access token,
    # DEFAULT_REVOCATION_TTL if +nil+ or not positive; +clock+ the clock the expiry is measured
    # by, SYSTEM_CLOCK by default.
    def initialize(ttl: nil, clock: nil)
      @ttl = ttl.nil? || ttl <= 0 ? DEFAULT_REVOCATION_TTL : ttl
      @clock = clock.nil? ? SYSTEM_CLOCK : clock
      @lock = Mutex.new
      @sessions = {} # [issuer, session id] => expiry
      @subjects = {} # [issuer, subject] => SubjectRevocation
    end

    # The number of revocations kept, expired ones included until the next write.
    def size
      @lock.synchronize { @sessions.size + @subjects.size }
    end
    alias length size

    # Drops the revocations that expired. The store purges on every write as well.
    def purge
      now = @clock.call
      @lock.synchronize { drop_expired(now) }
      nil
    end

    # Revokes the session for the ttl.
    def revoke_session(issuer, session_id)
      now = @clock.call
      @lock.synchronize do
        drop_expired(now)
        @sessions[[issuer, session_id]] = now + @ttl
      end
      nil
    end

    # Revokes the subject up to +revoked_at+ for the ttl; a more recent revocation of the same
    # subject is kept, so that an event delivered late does not shorten it.
    def revoke_subject(issuer, subject, revoked_at)
      now = @clock.call
      @lock.synchronize do
        drop_expired(now)
        key = [issuer, subject]
        existing = @subjects[key]
        revoked_at = existing.revoked_at if !existing.nil? && existing.revoked_at > revoked_at
        @subjects[key] = SubjectRevocation.new(revoked_at, now + @ttl)
      end
      nil
    end

    # Whether the session was revoked within the ttl.
    def session_revoked?(issuer, session_id)
      expiry = @lock.synchronize { @sessions[[issuer, session_id]] }
      !expiry.nil? && expiry > @clock.call
    end

    # The time of the most recent revocation of the subject within the ttl, else +nil+.
    def subject_revoked_at(issuer, subject)
      revocation = @lock.synchronize { @subjects[[issuer, subject]] }
      return nil if revocation.nil? || revocation.expires_at <= @clock.call

      revocation.revoked_at
    end

    def inspect
      "#<#{self.class.name} ttl=#{@ttl} size=#{size}>"
    end

    private

    # Called with the lock held.
    def drop_expired(now)
      @sessions.delete_if { |_, expiry| expiry <= now }
      @subjects.delete_if { |_, revocation| revocation.expires_at <= now }
    end
  end
end
