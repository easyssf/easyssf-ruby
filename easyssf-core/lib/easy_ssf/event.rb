# frozen_string_literal: true

module EasySsf
  # The member of an event that says who invoked it (CAEP 1.0, section 2).
  INITIATING_ENTITY = "initiating_entity"

  # What the events of all families have in common: one event of a SET (RFC 8417, section 2.2)
  # is its type and the members that go with it. With this an event can be published or handled
  # without knowing its family: Caep::Event, Risc::Event and Scim::Event include it, and so do
  # StreamEvent for the events about a stream itself and GenericEvent for every other type. The
  # subject of an event is not part of it: SSF 1.0 names it once for the SET (+sub_id+). The port
  # of +SsfEvent+ of the Java library.
  #
  # A class that includes it has +event_type+ (the event type, a URI) and +payload+ (the members
  # of the event, the value of its type in the +events+ claim) and gets +alias_name+ and
  # +initiator+ from them.
  module Event
    # The event type, a URI.
    def event_type
      raise NotImplementedError, "#{self.class.name} does not implement event_type"
    end

    # The members of the event, the value of its type in the +events+ claim.
    def payload
      raise NotImplementedError, "#{self.class.name} does not implement payload"
    end

    # The alias of the event type, such as +CaepSessionRevoked+; +nil+ for a type that has none.
    # Python's +alias+, which is a keyword in Ruby.
    def alias_name
      name = EventTypes.alias_of(event_type)
      name == event_type ? nil : name
    end

    # Who invoked the event, the +initiating_entity+ of CAEP 1.0, section 2, which events of
    # other families may carry as well, as an InitiatingEntity; +nil+ if the event does not say,
    # or says something else than CAEP knows.
    def initiator
      InitiatingEntity.from_value(Claims.string_member(payload, INITIATING_ENTITY))
    end
  end

  # The events of a SET (an EventToken), each as the type of its family: Caep::Event,
  # Risc::Event, Scim::Event, StreamEvent for the events about the stream itself, and
  # GenericEvent for an event type that has no model here. In the order of the +events+ claim,
  # which is one event in most cases. A payload that is not a JSON object is read as an empty one.
  def self.events_of(token)
    scim_subject = nil
    token.events.map do |event_type, value|
      payload = value.is_a?(Hash) ? value : {}
      typed = Caep::Event.of(event_type, payload) || Risc::Event.of(event_type, payload)
      if typed.nil? && !Scim::Operation.of(event_type).equal?(Scim::Operation::UNKNOWN)
        scim_subject ||= Scim::ScimSubject.of(Subject.from_claims(token.subject_id))
        typed = Scim::Event.of(event_type, scim_subject, payload)
      end
      typed = StreamEvent.new(event_type, payload) if typed.nil? && StreamEvent::EVENT_TYPES.include?(event_type)
      typed || GenericEvent.new(event_type, payload)
    end
  end
end
