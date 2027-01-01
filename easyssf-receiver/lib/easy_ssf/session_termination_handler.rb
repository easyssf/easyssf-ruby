# frozen_string_literal: true

# Session termination: ending the local sessions of the subject of an event, for applications
# whose sessions are not access tokens (an OIDC client with a session cookie, say), and matching
# the subject of an event with the claims of a logged-in user. The SessionTerminator protocol,
# the SessionTerminationHandler and EasySsf.subject_matches?; the port of +receiver/session.go+
# of the Go port and of +org.easyssf.receiver.session+.
module EasySsf
  # The event types that terminate all sessions of their subject's user by default.
  DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES = ["CaepCredentialChange"].freeze

  # A Handler that terminates local sessions in reaction to security events.
  #
  # Session events (by default CAEP session-revoked) terminate the session named by the event, or
  # all sessions of its user if it names no session. User events (by default CAEP
  # credential-change) terminate the session the event names, if any, by itself, and then all
  # sessions of the user: the session is ended whether or not the terminator finds the user of
  # the event in it, and it is all there is to end for an event that names no user. The
  # terminator is called twice for such an event. An event type of both lists is a user event.
  # Reauthentication events make the user of the session log in again without ending it, where
  # the terminator responds to +require_authentication+ (a SessionReauthenticator), and end it
  # otherwise. Logged events are logged with their subject and change nothing.
  #
  # Only sessions of users of the issuers the transmitter is responsible for are terminated
  # (EventContext#subject_issuers): an event whose subject names another issuer is ignored, and
  # the SessionTerminator is given the issuers for the subjects that name none.
  class SessionTerminationHandler
    include Handler

    # The event type URIs that terminate the session they name.
    attr_reader :session_event_types
    # The event type URIs that terminate all sessions of the user they name.
    attr_reader :user_event_types
    # The event type URIs that make the user of a session log in again.
    attr_reader :reauthentication_event_types
    # The event type URIs that are only logged.
    attr_reader :logged_event_types

    # +terminator+ is the SessionTerminator of the application, or a callable (see
    # EasySsf.as_session_terminator). +session_event_types+ are the event types (alias or URI)
    # that terminate the session they name: DEFAULT_SESSION_EVENT_TYPES if +nil+, none if empty.
    # +user_event_types+ are the event types (alias or URI) that terminate all sessions of the
    # user: DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES if +nil+, none if empty.
    # +reauthentication_event_types+ are the event types (alias or URI) that make the user of the
    # session their subject names log in again, or of all sessions of its user if it names none,
    # without ending the sessions; none by default. +logged_event_types+ are the event types
    # (alias or URI) that are logged with their subject and change nothing, to see what a
    # transmitter sends before acting on it; none by default. +logger+ is EasySsf.logger by
    # default.
    def initialize(terminator, session_event_types: nil, user_event_types: nil,
                   reauthentication_event_types: [], logged_event_types: [], logger: nil)
      @terminator = EasySsf.as_session_terminator(terminator)
      @session_event_types =
        EasySsf.resolve_event_types(session_event_types.nil? ? DEFAULT_SESSION_EVENT_TYPES : session_event_types)
      @user_event_types = EasySsf.resolve_event_types(
        user_event_types.nil? ? DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES : user_event_types
      )
      @reauthentication_event_types = EasySsf.resolve_event_types(reauthentication_event_types)
      @logged_event_types = EasySsf.resolve_event_types(logged_event_types)
      @logger = logger
    end

    # Terminates the sessions of the subjects of the session and user events of the SET.
    def handle(context)
      @session_event_types.each do |event_type|
        # an event type of both lists ends the session it names and the sessions of the user,
        # both below
        next if @user_event_types.include?(event_type) || !context.has_event?(event_type)

        apply(context, event_type, context.subject_for(event_type), false)
      end
      @user_event_types.each { |event_type| log_out(context, event_type) if context.has_event?(event_type) }
      @reauthentication_event_types.each do |event_type|
        apply(context, event_type, context.subject_for(event_type), true) if context.has_event?(event_type)
      end
      @logged_event_types.each { |event_type| log_event(context, event_type) if context.has_event?(event_type) }
      nil
    end

    def inspect
      "#<#{self.class.name} #{@terminator.inspect}>"
    end

    private

    def log
      @logger || EasySsf.logger
    end

    # Ends the session a user event names and the sessions of its user.
    def log_out(context, event_type)
      subject = context.subject_for(event_type)
      # the session the event names first, by itself: it is ended whether or not the receiver
      # finds the user of the event in it, and it is all there is to end for an event that names
      # no user
      apply(context, event_type, subject, false) unless subject.session.nil?
      apply(context, event_type, subject.without_session, false) if subject.has_user? || subject.session.nil?
    end

    def log_event(context, event_type)
      log.info do
        "event logged, no session was ended event=#{EventTypes.alias_of(event_type)} " \
          "jti=#{context.event_token.jti} subject=#{EasySsf.describe_subject(context.subject_for(event_type))}"
      end
    end

    def apply(context, event_type, subject, reauthenticate)
      event = EventTypes.alias_of(event_type)
      if subject.empty?
        log.warn do
          "event has no subject that identifies a session or user, no sessions were terminated " \
            "event=#{event} jti=#{context.event_token.jti}"
        end
        return
      end
      issuer = Internal.issuer_of(subject)
      unless issuer.nil? || context.subject_issuer?(issuer)
        # the signature of the SET proves who sent it, not that the sender is responsible for the
        # subject
        log.warn do
          "event names a subject of an issuer the transmitter is not responsible for, no sessions were " \
            "terminated event=#{event} jti=#{context.event_token.jti} issuer=#{issuer} " \
            "transmitter=#{context.event_token.issuer}"
        end
        return
      end
      if reauthenticate && @terminator.respond_to?(:require_authentication)
        sessions = @terminator.require_authentication(subject, context.subject_issuers)
        log.info do
          "session(s) have to log in again event=#{event} sessions=#{sessions} " \
            "subject=#{EasySsf.describe_subject(subject)}"
        end
        return
      end
      terminated = @terminator.terminate_sessions(subject, context.subject_issuers)
      log.info do
        "terminated session(s) event=#{event} terminated=#{terminated} subject=#{EasySsf.describe_subject(subject)}"
      end
    end
  end

  class << self
    # The subject for the log: <tt>session <id></tt>, <tt>user <value></tt> or
    # <tt>session or subject <id></tt> for an opaque identifier.
    def describe_subject(subject)
      session_id = subject.session_id
      return "session #{session_id}" unless session_id.nil?

      user = subject.user_identifier
      return "user #{user.value || user.format}" unless user.nil?

      "session or subject #{subject.opaque_id}"
    end

    # -- matching the subject of an event with the claims of a logged-in user ------------------------

    # Whether the subject of a security event refers to a user or session that is described by
    # +claims+ (a Hash with String keys), typically the claims of the ID token the user logged in
    # with: +sid+ for a session, +iss+ and +sub+, +email+ or +phone_number+ for a user. +name+ is
    # the name of the user, compared with the subject of the event if the claims have no +sub+;
    # +nil+ for none.
    #
    # An +iss_sub+ identifier names the user at an issuer, so both have to match: claims without
    # an +iss+ never match such a subject. A session is matched by its +sid+ and, if the event
    # names the issuer of the session or of its user, by that issuer as well.
    #
    # A +scim+ identifier (RFC 9967) names a resource of a SCIM service provider, whose
    # identifiers an OpenID Provider may or may not share; it is matched with the
    # DEFAULT_SCIM_ATTRIBUTE_CLAIMS, see subject_matches_with?.
    #
    # Most identifiers name no issuer: an email address, a phone number, a session or opaque
    # identifier and a SCIM resource match a user of any issuer. Where users of several issuers
    # log in, use subject_matches_within? with the issuers the transmitter of the event is
    # responsible for.
    def subject_matches?(subject, claims, name: nil)
      subject_matches_with?(subject, claims, name, DEFAULT_SCIM_ATTRIBUTE_CLAIMS)
    end

    # subject_matches? with the attributes of a +scim+ subject (RFC 9967) and the claim each is
    # compared with, as pairs (an Array of pairs or a Hash), for example +externalId+ with +sub+;
    # the subject matches if any pair does. A SCIM attribute that is multi-valued, such as
    # +emails+, matches if any of its values (the +value+ of each entry) does. Values compared
    # with the +email+ claim match ignoring case, all others exactly.
    def subject_matches_with?(subject, claims, name, scim_attribute_claims)
      subject_matches_within?(subject, claims, name: name, scim_attribute_claims: scim_attribute_claims)
    end

    # subject_matches_with? within the issuers the transmitter of the event is responsible for
    # (EventContext#subject_issuers, what a SessionTerminator is given): the subject only matches
    # claims whose +iss+ is one of them, so claims without an +iss+ never match. +nil+ for
    # +issuers+ matches whatever the issuer; an empty Array matches nothing.
    # +scim_attribute_claims+ are the DEFAULT_SCIM_ATTRIBUTE_CLAIMS if +nil+.
    def subject_matches_within?(subject, claims, name: nil, scim_attribute_claims: nil, issuers: nil)
      scim_attribute_claims = DEFAULT_SCIM_ATTRIBUTE_CLAIMS if scim_attribute_claims.nil?
      unless issuers.nil?
        claims_issuer = Internal.claim_string(claims, "iss")
        return false if claims_issuer.nil? || !issuers.include?(claims_issuer)
      end
      session_id = Internal.claim_string(claims, "sid")
      user_subject = Internal.claim_string(claims, "sub") || (Claims.blank?(name) ? nil : name)
      session = subject.session
      unless session.nil?
        return false if session.value.nil? || session.value != session_id

        # the session belongs to the issuer the event names, in the session identifier or the
        # user it belongs to; session identifiers are not unique across issuers
        issuer = session.issuer || subject.user&.issuer
        return issuer.nil? || issuer == Internal.claim_string(claims, "iss")
      end
      user_identifier = subject.user_identifier
      unless user_identifier.nil?
        return Internal.matches_user?(user_identifier, claims, user_subject, scim_attribute_claims)
      end

      opaque_id = subject.opaque_id
      # an opaque identifier does not tell whether it names a session or a user
      !opaque_id.nil? && [session_id, user_subject].include?(opaque_id)
    end
  end

  # Private helpers of the receiver, not API.
  module Internal
    class << self
      # The issuer the subject names: the one of its session or, as a session belongs to its
      # user, of the user; +nil+ if it names none.
      def issuer_of(subject)
        subject.session&.issuer || subject.issuer
      end

      # Whether the identifier of a user matches the claims.
      def matches_user?(user, claims, user_subject, scim_attribute_claims)
        value = user.value
        case user.format
        when Format::ISS_SUB
          !value.nil? && value == user_subject && !user.issuer.nil? && user.issuer == claim_string(claims, "iss")
        when Format::EMAIL
          !value.nil? && same_email?(value, claim_string(claims, "email"))
        when Format::OPAQUE
          !value.nil? && value == user_subject
        when Format::ALIASES
          user.aliases.any? { |identifier| matches_user?(identifier, claims, user_subject, scim_attribute_claims) }
        when Format::SCIM
          resource = Scim::ScimSubject.from_identifier(user)
          !resource.nil? && matches_scim_resource?(resource, claims, user_subject, scim_attribute_claims)
        else
          # phone_number, account, did, uri and unknown formats: a claim of the same name
          !value.nil? && value == claim_string(claims, user.format)
        end
      end

      # Whether any of the attribute-claim pairs matches the SCIM resource.
      def matches_scim_resource?(resource, claims, user_subject, scim_attribute_claims)
        scim_attribute_claims.any? do |attribute, claim_name|
          claim_value = claim_name == "sub" ? user_subject : claim_string(claims, claim_name)
          next false if claim_value.nil?

          scim_attribute_values(resource, attribute.to_s).any? do |value|
            (claim_name == "email" && same_email?(value, claim_value)) || value == claim_value
          end
        end
      end

      # The values of an attribute of a SCIM resource: the string of a single-valued attribute,
      # the id resolved from the uri if the resource has no id attribute, or the strings and the
      # +value+ members of a multi-valued attribute such as +emails+.
      def scim_attribute_values(resource, attribute)
        return [resource.id].compact if attribute == "id"

        value = resource.claims[attribute]
        case value
        when String
          Claims.blank?(value) ? [] : [value]
        when Array
          value.filter_map do |element|
            case element
            when String then Claims.blank?(element) ? nil : element
            when Hash then Claims.string_member(element, "value")
            end
          end
        else
          []
        end
      end

      # A claim as text: a string as it is, +nil+ and <tt>""</tt> as +nil+, anything else rendered
      # as JSON would, so that a numeric +sub+ still compares.
      def claim_string(claims, name)
        value = claims.is_a?(Hash) ? claims[name] : nil
        case value
        when nil then nil
        when String then value.empty? ? nil : value
        when Float then value.finite? && value == value.floor ? value.to_i.to_s : value.to_s
        else value.to_s
        end
      end

      # Whether two email addresses are the same, ignoring case; +nil+ is the same as nothing.
      def same_email?(value, other)
        !value.nil? && !other.nil? && value.downcase(:fold) == other.downcase(:fold)
      end
    end
  end
end
