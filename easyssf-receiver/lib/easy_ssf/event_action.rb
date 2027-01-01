# frozen_string_literal: true

module EasySsf
  # Something an application does when an event arrives, under a name the configuration maps
  # event types to ("this event logs the user out, that one is only logged"). An application adds
  # actions of its own, or replaces one of the receiver by an action of the same name. The port
  # of +SsfEventAction+ of the Java library.
  #
  # What Handler says about handling at least once holds here as well: an action is idempotent,
  # and one that raises has the SET delivered again.
  #
  # The actions for sessions are applied by the SessionTerminationHandler; their names are
  # constants here.
  module EventAction
    # The action that ends the session an event names, or all sessions of its user if it names none.
    TERMINATE_SESSION = "terminate-session"
    # The action that ends the session an event names, if any, and all sessions of its user.
    LOGOUT_USER = "logout-user"
    # The action that takes the login out of the session an event names, which stays.
    REQUIRE_AUTHENTICATION = "require-authentication"
    # The action that logs an event with its subject and does nothing else.
    LOG = "log"
    # Maps an event type to nothing, which takes a default away.
    IGNORE = "ignore"
    # The actions for the sessions of an application that logs users in. They need a
    # SessionTerminator and are not applied where there is none.
    SESSION_ACTIONS = [TERMINATE_SESSION, LOGOUT_USER, REQUIRE_AUTHENTICATION].freeze

    # The name the configuration refers to the action by, in lower case with hyphens,
    # +require-authentication+ for instance.
    def name
      raise NotImplementedError, "#{self.class.name} does not implement name"
    end

    # Applies the action to one event of a SET. +event+ has the accessors of its type (an Event),
    # +context+ is the SET it came in (an EventContext): its subject, issuer and +jti+, and the
    # issuers its transmitter is responsible for.
    def apply(event, context)
      raise NotImplementedError, "#{self.class.name} does not implement apply(event, context)"
    end
  end

  # What the events do that +event-actions+ says nothing of.
  DEFAULT_EVENT_ACTIONS = {
    "CaepSessionRevoked" => EventAction::TERMINATE_SESSION,
    "CaepCredentialChange" => EventAction::LOGOUT_USER
  }.freeze

  # Reads what a configuration maps event types to: the event types by their URI and the names
  # of the actions as actions have them, in lower case with hyphens (+LOGOUT_USER+ is
  # +logout-user+). An event type is named by its URI or alias, and an alias is found whatever
  # its case is, as a configuration does not always keep it, an environment variable for instance
  # (EventTypes.resolve_name). Where two entries name one event type, the one in another case
  # than the alias is written in goes before the one that writes it as it is, a default for
  # instance, and otherwise the later one. An entry without an action is left out.
  #
  # Returns the name of the action of each event type URI, in the order of the configuration; an
  # action that does nothing, +ignore+, is an entry like any other, for the caller to take out.
  #
  # Raises UnknownEventTypeError if a key is no event type, neither a URI nor an alias, so that
  # a mapping for nothing is noticed.
  def self.resolve_action_names(configured)
    resolved = {}
    # what is written in another case came from where the case is not kept, the environment,
    # which is to win over a file and over the defaults. An event type keeps the place of its
    # first entry, whichever entry says what it does
    in_another_case = Set.new
    configured.each do |event_type, action|
      event_type = event_type.to_s
      uri = EventTypes.resolve_name(event_type)
      raise UnknownEventTypeError.new(event_type, action) if uri.nil?
      next if !action.is_a?(String) || Claims.blank?(action)

      as_written = uri == EventTypes.resolve(event_type)
      next if as_written && in_another_case.include?(uri)

      in_another_case << uri unless as_written
      resolved[uri] = action.strip.downcase.tr("_", "-")
    end
    resolved
  end
end
