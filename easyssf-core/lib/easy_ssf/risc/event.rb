# frozen_string_literal: true

module EasySsf
  module Risc
    # A RISC 1.0 event of a SET, with typed access to the few attributes RISC defines. Most RISC
    # events have no attributes; #payload is the event as received for anything else. An accessor
    # returns +nil+ when the attribute is absent.
    #
    # The subject of the event is the +sub_id+ of the SET, the subject of the event context in a
    # handler.
    class Event
      include EasySsf::Event

      # The event type URI.
      attr_reader :event_type
      # The kind of event.
      attr_reader :kind
      # The event payload as received.
      attr_reader :payload

      class << self
        # The RISC event with the given type (URI or alias) and payload; +nil+ if the type is not
        # a RISC event. Lenient: no payload is an empty one.
        def of(event_type, payload = nil)
          kind = Kind.of(event_type)
          return nil if kind.nil?

          new(EventTypes.resolve(event_type), kind, payload.nil? ? {} : payload)
        end

        # The RISC events of a SET, in the order of their event type URIs (sorted, as the Go port
        # does, so that the order is the same whatever the transmitter sent). A payload that is
        # not a JSON object is read as an empty one.
        def in_token(token)
          token.events.keys.sort.filter_map do |event_type|
            of(event_type, Claims.object_member(token.events, event_type))
          end
        end
      end

      def initialize(event_type, kind, payload)
        @event_type = event_type
        @kind = kind
        @payload = payload
      end

      # The +reason+ of an Kind::ACCOUNT_DISABLED: +hijacking+ or +bulk-account+.
      def reason
        string("reason")
      end

      # The +new-value+ of an Kind::IDENTIFIER_CHANGED, the new identifier.
      def new_value
        string("new-value")
      end

      # The +credential_type+ of a Kind::CREDENTIAL_COMPROMISE, one of the values of CAEP's
      # credential-change (+password+, +pin+, +x509+, ...).
      def credential_type
        string("credential_type")
      end

      # The +event_timestamp+ of a Kind::CREDENTIAL_COMPROMISE, when the transmitter discovered
      # the compromise (a Time in UTC). RISC defines seconds since the epoch; a value that is
      # clearly milliseconds is accepted too. +nil+ if absent.
      def event_timestamp
        Claims.event_timestamp(@payload["event_timestamp"])
      end

      # The +reason_admin+ of a Kind::CREDENTIAL_COMPROMISE, the reason for administrators. RISC
      # leaves the type open; a localizable object as CAEP defines it is returned as its JSON text.
      def reason_admin
        text("reason_admin")
      end

      # The +reason_user+ of a Kind::CREDENTIAL_COMPROMISE, the reason for the end user.
      def reason_user
        text("reason_user")
      end

      def inspect
        "#<#{self.class.name} #{@kind} #{@event_type.inspect}>"
      end

      private

      def string(name)
        Claims.string_member(@payload, name)
      end

      # A claim as text: a string as it is, anything else as its compact JSON with the member
      # names sorted as Go's +json.Marshal+ does, +nil+ if absent.
      def text(name)
        value = @payload[name]
        return value if value.nil? || value.is_a?(String)

        Internal.json_text(value)
      end
    end
  end
end
