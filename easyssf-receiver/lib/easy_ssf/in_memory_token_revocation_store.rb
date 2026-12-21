# frozen_string_literal: true

module EasySsf
  # A TokenRevocationStore that keeps revocations in memory for a fixed time. Its content is lost
  # on restart and not shared between instances.
  #
  # An expired revocation is no longer answered from the moment it expires. It is removed from
  # memory with a revocation that follows, at most once a minute (or once per ttl if that is
  # shorter): going through all revocations with every new one would make a burst of them take
  # quadratic time.
  #
  # Safe for concurrent use: a Mutex guards the revocations, every method is atomic.
  class InMemoryTokenRevocationStore
    include TokenRevocationStore

    # How often the store goes through its revocations to remove the expired ones, at most, in
    # seconds.
    MAX_CLEANUP_INTERVAL = 60
    private_constant :MAX_CLEANUP_INTERVAL

    # A revoked subject: up to when its tokens are revoked and when the revocation expires.
    SubjectRevocation = Struct.new(:revoked_at, :expires_at)
    private_constant :SubjectRevocation

    # +ttl+ is how long a revocation is kept in seconds, the maximum lifetime of an access token,
    # DEFAULT_REVOCATION_TTL if +nil+ or not positive; +clock+ the clock the expiry is measured
    # by, SYSTEM_CLOCK by default.
    def initialize(ttl: nil, clock: nil)
      @ttl = ttl.nil? || ttl <= 0 ? DEFAULT_REVOCATION_TTL : ttl
      @clock = clock.nil? ? SYSTEM_CLOCK : clock
      @cleanup_interval = [@ttl, MAX_CLEANUP_INTERVAL].min
      @next_cleanup = @clock.call + @cleanup_interval
      @lock = Mutex.new
      @sessions = {} # [issuer, session id] => expiry
      @subjects = {} # [issuer, subject] => SubjectRevocation
    end

    # The number of revocations in memory, the expired ones that were not removed yet included
    # (+Size+ of the Go port).
    def size
      @lock.synchronize { @sessions.size + @subjects.size }
    end
    alias length size

    # Drops the revocations that expired, now. The store does so on a write as well, at most once
    # a minute.
    def purge
      now = @clock.call
      @lock.synchronize do
        @next_cleanup = now
        drop_expired(now)
      end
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
        # an event delivered late must not shorten a more recent revocation; one that is expired
        # does not count, it is only still there because expired ones are not removed every time
        if !existing.nil? && existing.expires_at > now && existing.revoked_at > revoked_at
          revoked_at = existing.revoked_at
        end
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
      return if now < @next_cleanup

      @next_cleanup = now + @cleanup_interval
      @sessions.delete_if { |_, expiry| expiry <= now }
      @subjects.delete_if { |_, revocation| revocation.expires_at <= now }
    end
  end
end
