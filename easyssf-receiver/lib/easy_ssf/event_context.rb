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
    # The issuers the transmitter of the SET is responsible for: its own, the +iss+ of the SET,
    # first, and those the receiver was told it may name subjects of
    # (<tt>easyssf.receiver.subject-issuers</tt>); a frozen Array. A handler acts on the users,
    # sessions and tokens of these issuers only, whatever the subject of the event names: the
    # signature of a SET proves who sent it, not that the sender is responsible for the subject.
    # With several transmitters, the identity providers of the tenants of an application for
    # instance, this keeps one from ending the sessions of the users of another.
    attr_reader :subject_issuers

    # +token+ is the verified SET, +delivery+ how it arrived (a DeliveryMethod, its name or a
    # Symbol), +subject_issuers+ the issuers the transmitter of the SET is responsible for besides
    # its own, see #subject_issuers; none by default.
    def initialize(token, delivery, subject_issuers = nil)
      @event_token = token
      @subject = Subject.from_claims(token.subject_id)
      @delivery_method = DeliveryMethod.of(delivery)
      issuers = Claims.blank?(token.issuer) ? [] : [token.issuer]
      Array(subject_issuers).each do |issuer|
        issuers << issuer unless Claims.blank?(issuer) || issuers.include?(issuer)
      end
      @subject_issuers = issuers.freeze
      @events = EasySsf.events_of(token).freeze
      freeze
    end

    # The events of the SET, each as the type of its family: Caep::Event, Risc::Event,
    # Scim::Event, StreamEvent for the events about the stream itself, and GenericEvent for an
    # event type that has no model here. An event knows its type, alias and payload (Event), and
    # has the accessors of its family; its subject is subject_for of its type. In the order of
    # the SET, which is one event in most cases.
    #
    # With +kind+, the events that are of that class only: <tt>context.events(Caep::Event)</tt>
    # for the CAEP events, empty if there is none.
    def events(kind = nil)
      kind.nil? ? @events.dup : @events.grep(kind)
    end

    # Whether +issuer+ is one of the #subject_issuers.
    def subject_issuer?(issuer)
      @subject_issuers.include?(issuer)
    end

    # The key for making the side effects of a handler idempotent, the issuer and +jti+ of the
    # SET joined to one String as in the other easyssf libraries: a SET is handled at least once,
    # not exactly once (see Handler). Two SETs of different issuers can share it, see
    # EventToken#idempotency_key; #identity is the key that no two SETs share.
    def idempotency_key
      @event_token.idempotency_key
    end

    # The issuer and the +jti+ of the SET as a pair, EventToken#identity: what tells the SET from
    # every other one, where the joined text of #idempotency_key does not. A frozen Array of two
    # Strings, fit as a Hash key, or for the two columns of a key in a database.
    def identity
      @event_token.identity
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
