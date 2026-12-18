# frozen_string_literal: true

module EasySsf
  # A verified EventToken together with convenient, alias-aware access to its events and subjects.
  # Passed to every Handler. Immutable, so a handler can hand it to another thread.
  class EventContext
    # The verified SET.
    attr_reader :event_token
    # How the SET arrived, a DeliveryMethod.
    attr_reader :delivery_method
    # The subject of the SET, taken from its top-level +sub_id+ claim; empty if the SET has none.
    attr_reader :subject

    # +token+ is the verified SET, +delivery+ how it arrived (a DeliveryMethod, its name or a
    # Symbol).
    def initialize(token, delivery)
      @event_token = token
      @subject = Subject.from_claims(token.subject_id)
      @delivery_method = DeliveryMethod.of(delivery)
      freeze
    end

    # The key for making the side effects of a handler idempotent, the issuer and +jti+ of the
    # SET: a SET is handled at least once, not exactly once (see Handler).
    def idempotency_key
      @event_token.idempotency_key
    end

    # The event type URIs contained in the SET, in the order received.
    def event_types
      @event_token.events.keys
    end

    # Whether the SET contains an event of the given type, named by alias (such as
    # +CaepSessionRevoked+) or URI.
    def has_event?(alias_or_uri)
      @event_token.events.key?(EventTypes.resolve(alias_or_uri))
    end

    # The payload of the event of the given type (alias or URI), +nil+ if the SET has no such
    # event or its payload is not a JSON object.
    def event(alias_or_uri)
      payload = @event_token.events[EventTypes.resolve(alias_or_uri)]
      payload.is_a?(Hash) ? payload : nil
    end

    # The subject of the event of the given type: the top-level +sub_id+ claim of the SET or, for
    # transmitters following earlier SSF drafts, the +subject+ member of the event payload. SETs
    # without the top-level claim reach a handler only in the SubjectCompatibilityMode::LEGACY
    # subject compatibility mode of the verifier.
    def subject_for(alias_or_uri)
      return @subject unless @subject.empty?

      legacy = Claims.object_member(event(alias_or_uri), "subject")
      legacy.nil? ? Subject.empty : Subject.from_claims(legacy)
    end

    # The time the event of the given type occurred (a Time in UTC): its +event_timestamp+ or, if
    # absent, the time the SET was issued.
    def event_timestamp(alias_or_uri)
      payload = event(alias_or_uri)
      timestamp = Claims.event_timestamp(payload["event_timestamp"]) unless payload.nil?
      timestamp.nil? ? @event_token.issued_at : timestamp
    end

    def inspect
      "#<#{self.class.name} token=#{@event_token.inspect} delivery=#{@delivery_method}>"
    end
  end
end
