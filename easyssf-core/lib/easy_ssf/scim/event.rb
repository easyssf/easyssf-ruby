# frozen_string_literal: true

module EasySsf
  module Scim
    # A SCIM Event (RFC 9967) of a SET, with typed access to the common payload attributes of
    # section 2.2: the resource as #data in full mode, the modified #attributes in notice mode,
    # and the ETag #version of the resource after the event. The +txn+ that groups the SETs of one
    # transaction is a claim of the EasySsf::EventToken.
    #
    # A SET may carry several SCIM Events; RFC 9967 then has them arise from the same change of
    # the same resource, so they share the #subject.
    class Event
      include EasySsf::Event

      # The event type URI.
      attr_reader :event_type
      # What the event reports.
      attr_reader :operation
      # The SCIM resource the event is about, +nil+ if the +sub_id+ of the SET is not a +scim+
      # subject identifier (which RFC 9967 requires, but a handler should expect).
      attr_reader :subject
      # The event payload as received.
      attr_reader :payload

      class << self
        # The event with the given type (URI or alias), the SCIM subject of the SET (+nil+ if it
        # has none) and the payload; +nil+ if the type is not one of SCIM Events. Lenient: no
        # payload is an empty one.
        def of(event_type, subject = nil, payload = nil)
          operation = Operation.of(event_type)
          return nil if operation.equal?(Operation::UNKNOWN)

          new(EventTypes.resolve(event_type), operation, subject, payload.nil? ? {} : payload)
        end

        # The SCIM Events of a SET, in the order of their event type URIs (sorted, as the Go port
        # does, so that the order is the same whatever the transmitter sent). A payload that is
        # not a JSON object is read as an empty one.
        def in_token(token)
          subject = ScimSubject.of(Subject.from_claims(token.subject_id))
          token.events.keys.sort.filter_map do |event_type|
            of(event_type, subject, Claims.object_member(token.events, event_type))
          end
        end
      end

      def initialize(event_type, operation, subject, payload)
        @event_type = event_type
        @operation = operation
        @subject = subject
        @payload = payload
      end

      # Whether the payload carries the resource as #data: the event type ends in <tt>:full</tt>.
      def full?
        @event_type.end_with?(":full")
      end

      # Whether the payload only names the modified #attributes: the event type ends in
      # <tt>:notice</tt>. A receiver may fetch the resource from the SCIM service provider with a
      # GET of the subject's uri.
      def notice?
        @event_type.end_with?(":notice")
      end

      # The +data+ of a full event: the representation of the created or replaced resource, or the
      # PatchOp applied; +nil+ if absent.
      def data
        Claims.object_member(@payload, "data")
      end

      # The +attributes+ of a notice event: the paths of the attributes created, modified or
      # removed; empty if absent.
      def attributes
        Claims.strings(@payload["attributes"])
      end

      # The ETag +version+ of the resource after the event, +nil+ if absent.
      def version
        Claims.string_member(@payload, "version")
      end

      # The HTTP +method+ of the request an Operation::ASYNC_RESPONSE reports on, +nil+ for other
      # events.
      #
      # The name is the one of the other ports and shadows Object#method; with a name given this
      # is Object#method still, and #http_method is the same accessor under a name of its own.
      def method(*name)
        name.empty? ? http_method : super
      end

      # The HTTP +method+ of the request an Operation::ASYNC_RESPONSE reports on, see #method.
      def http_method
        Claims.string_member(@payload, "method")
      end

      # The HTTP +status+ of the request an Operation::ASYNC_RESPONSE reports on, as a string like
      # the SCIM bulk response has it; +nil+ for other events.
      def status
        Claims.string_member(@payload, "status")
      end

      # The SCIM error +response+ of a failed request an Operation::ASYNC_RESPONSE reports on,
      # with +scimType+ and +detail+; +nil+ if the request succeeded or for other events.
      def response
        Claims.object_member(@payload, "response")
      end

      def inspect
        "#<#{self.class.name} #{@operation} #{@event_type.inspect}>"
      end
    end
  end
end
