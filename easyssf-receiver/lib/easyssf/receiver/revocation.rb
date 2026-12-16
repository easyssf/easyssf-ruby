# frozen_string_literal: true

# Token revocation: what session-revoked events revoke, for resource servers to check. The
# TokenRevocationStore protocol and its in-memory implementation, EasySsf.revoked?, the
# TokenRevocationHandler that fills the store from events, and EasySsf.reject_if_revoked, which a
# framework integration rejects revoked tokens with (the Rack middleware is
# EasySsf::Rack::RevocationMiddleware in +easyssf/receiver/rack+). The port of
# +receiver/revocation.go+ of the Go port.
module EasySsf
  # How long the in-memory store keeps a revocation by default, in seconds: 24 hours, the maximum
  # lifetime of an access token.
  DEFAULT_REVOCATION_TTL = 24 * 60 * 60

  # The event types that revoke sessions by default.
  DEFAULT_SESSION_EVENT_TYPES = ["CaepSessionRevoked"].freeze

  # The +WWW-Authenticate+ header of the 401 a revoked token is answered with (RFC 6750, 3.1).
  REVOKED_WWW_AUTHENTICATE = 'Bearer error="invalid_token", error_description="The token was revoked"'

  # The claims of an access token or session the revocation check reads: +issuer+ (the +iss+
  # claim; a token without one is not revoked), +subject+ (the +sub+ claim), +session_id+ (the
  # +sid+ claim) and +issued_at+ (the +iat+ claim as a Time, or the time a session was
  # established; +nil+ if unknown). All are keyword arguments and +nil+ by default.
  TokenClaims = Data.define(:issuer, :subject, :session_id, :issued_at) do
    def initialize(issuer: nil, subject: nil, session_id: nil, issued_at: nil)
      super
    end
  end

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

  # A Handler that records the session or subject of revocation events (by default CAEP
  # session-revoked) in the TokenRevocationStore.
  #
  # A session event that names a session revokes the tokens of that session; one that only names
  # a user revokes all tokens of that user issued up to the time of the event. A user event (none
  # by default, +CaepCredentialChange+ for an application whose sessions are cookies) always
  # revokes all tokens of the user.
  class TokenRevocationHandler
    include Handler

    # The event type URIs that revoke the session they name.
    attr_reader :session_event_types
    # The event type URIs that revoke all tokens of the user they name.
    attr_reader :user_event_types

    # +store+ is where revocations are recorded. +session_event_types+ are the event types (alias
    # or URI) that revoke the session they name, or all tokens of the user if they name none:
    # DEFAULT_SESSION_EVENT_TYPES if +nil+, none if empty. +user_event_types+ are the event types
    # (alias or URI) that revoke all tokens of the user they name, whether or not the event names
    # a session: none if +nil+ or empty. +logger+ is EasySsf.logger by default.
    def initialize(store, session_event_types: nil, user_event_types: nil, logger: nil)
      @store = store
      @session_event_types =
        EasySsf.resolve_event_types(session_event_types.nil? ? DEFAULT_SESSION_EVENT_TYPES : session_event_types)
      @user_event_types = EasySsf.resolve_event_types(user_event_types.nil? ? [] : user_event_types)
      @logger = logger
    end

    # Records the revocations of the session and user events of the SET.
    def handle(context)
      @session_event_types.each do |event_type|
        revoke(context, event_type, user_event: false) if context.has_event?(event_type)
      end
      @user_event_types.each do |event_type|
        revoke(context, event_type, user_event: true) if context.has_event?(event_type)
      end
      nil
    end

    def inspect
      "#<#{self.class.name} session_event_types=#{@session_event_types.inspect} " \
        "user_event_types=#{@user_event_types.inspect}>"
    end

    private

    def log
      @logger || EasySsf.logger
    end

    def revoke(context, event_type, user_event:)
      subject = context.subject_for(event_type)
      subject = subject.without_session if user_event
      revoked_at = context.event_timestamp(event_type)
      event = EventTypes.alias_of(event_type)
      transmitter = context.event_token.issuer
      session_id = subject.session_id
      sub = subject.sub
      opaque_id = subject.opaque_id
      if !session_id.nil?
        issuer = session_issuer(subject) || transmitter
        @store.revoke_session(issuer, session_id)
        log.info { "revoked access tokens of session event=#{event} session=#{session_id} issuer=#{issuer}" }
      elsif !sub.nil?
        issuer = subject.user_identifier&.issuer || transmitter
        @store.revoke_subject(issuer, sub, revoked_at)
        log.info { "revoked access tokens of subject event=#{event} subject=#{sub} issuer=#{issuer}" }
      elsif !opaque_id.nil?
        # an opaque identifier does not tell whether it names a session or a user
        @store.revoke_session(transmitter, opaque_id)
        @store.revoke_subject(transmitter, opaque_id, revoked_at)
        log.info { "revoked access tokens of session or subject event=#{event} id=#{opaque_id} issuer=#{transmitter}" }
      else
        log.warn do
          "event has no subject that identifies a session or user by sid or sub, no tokens were revoked " \
            "event=#{event} jti=#{context.event_token.jti}"
        end
      end
    end

    # The issuer a session belongs to: of the session identifier, else of the user.
    def session_issuer(subject)
      subject.session&.issuer || subject.user&.issuer
    end
  end

  class << self
    # Whether an access token was revoked: it is bound to a revoked session, or it belongs to a
    # revoked subject and was issued at or before the revocation (a token without +issued_at+ is
    # revoked with its subject). A token without an issuer is not revoked. +store+ is a
    # TokenRevocationStore, +claims+ the TokenClaims of the token. A failure of the store raises.
    def revoked?(store, claims)
      return false if Claims.blank?(claims.issuer)
      return true if !Claims.blank?(claims.session_id) && store.session_revoked?(claims.issuer, claims.session_id)
      return false if Claims.blank?(claims.subject)

      revoked_at = store.subject_revoked_at(claims.issuer, claims.subject)
      return false if revoked_at.nil?

      claims.issued_at.nil? || claims.issued_at <= revoked_at
    end

    # The event type URIs of the given aliases or URIs, in order; a frozen Array.
    def resolve_event_types(types)
      types.map { |type| EventTypes.resolve(type) }.freeze
    end

    # -- rejecting revoked tokens --------------------------------------------------------------------

    # Whether a request must be rejected because its access token was revoked: what every
    # framework integration calls after the middleware that validated the token left its claims
    # on the request. +nil+ is a request without a token, which passes. A failure of the store
    # raises; answer it with 503, not with 401.
    def reject_if_revoked(store, claims) # rubocop:disable Naming/PredicateMethod
      return false if claims.nil?

      revoked?(store, claims)
    end
  end
end
