# frozen_string_literal: true

# Token revocation: what session-revoked events revoke, for resource servers to check. The
# TokenRevocationStore protocol and its in-memory implementation, EasySsf.revoked?, the
# TokenRevocationHandler that fills the store from events, and EasySsf.reject_if_revoked, which a
# framework integration rejects revoked tokens with (the Rack middleware is
# EasySsf::Rack::RevocationMiddleware in <tt>easy_ssf/rack</tt>). The port of
# +receiver/revocation.go+ of the Go port.
module EasySsf
  # How long the in-memory store keeps a revocation by default, in seconds: 24 hours, the maximum
  # lifetime of an access token.
  DEFAULT_REVOCATION_TTL = 24 * 60 * 60

  # The event types that revoke sessions by default.
  DEFAULT_SESSION_EVENT_TYPES = ["CaepSessionRevoked"].freeze

  # The +WWW-Authenticate+ header of the 401 a revoked token is answered with (RFC 6750, 3.1).
  REVOKED_WWW_AUTHENTICATE = 'Bearer error="invalid_token", error_description="The token was revoked"'

  # A Handler that records the session or subject of revocation events (by default CAEP
  # session-revoked) in the TokenRevocationStore.
  #
  # A session event that names a session revokes the tokens of that session; one that only names
  # a user revokes all tokens of that user issued up to the time of the event. A user event (none
  # by default, +CaepCredentialChange+ or +RiscAccountDisabled+ for instance) is about the user
  # even if its subject names a session as well: it revokes all tokens of the user issued up to
  # the time of the event; a subject that only names a session still revokes that.
  #
  # Tokens are revoked at the issuer the subject names, else at the transmitter, and only at an
  # issuer the transmitter is responsible for (EventContext#subject_issuers): an event whose
  # subject names another issuer is ignored.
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
      if user_event
        # widened to the user where the subject tells one; a subject that only names a session
        # still revokes that
        user_subject = subject.without_session
        subject = user_subject unless user_subject.sub.nil?
      end
      revoked_at = context.event_timestamp(event_type)
      event = EventTypes.alias_of(event_type)
      transmitter = context.event_token.issuer
      session_id = subject.session_id
      sub = subject.sub
      opaque_id = subject.opaque_id
      if !session_id.nil?
        issuer = session_issuer(subject) || transmitter
        return unless subject_issuer?(context, event, issuer)

        @store.revoke_session(issuer, session_id)
        log.info { "revoked access tokens of session event=#{event} session=#{session_id} issuer=#{issuer}" }
      elsif !sub.nil?
        issuer = subject.user_identifier&.issuer || transmitter
        return unless subject_issuer?(context, event, issuer)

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

    # Whether the transmitter of the event may revoke tokens of the given issuer: its own, or one
    # it was given besides. The signature of a SET proves who sent it, not that the sender is
    # responsible for the subject.
    def subject_issuer?(context, event, issuer)
      return true if context.subject_issuer?(issuer)

      log.warn do
        "event names a subject of an issuer the transmitter is not responsible for, no tokens were revoked " \
          "event=#{event} jti=#{context.event_token.jti} issuer=#{issuer} transmitter=#{context.event_token.issuer}"
      end
      false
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
