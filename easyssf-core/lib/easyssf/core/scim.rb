# frozen_string_literal: true

module EasySsf
  # SCIM Events (RFC 9967): the operations, the scim subject (a SCIM resource named by its +uri+,
  # +id+ and +externalId+) and typed access to the +attributes+ and +data+ members of the payload.
  # The port of +ssf/scim+ of the Go port and of +org.easyssf.core.scim+.
  module Scim
    # What a SCIM Event (RFC 9967) reports, independent of whether its payload carries the
    # resource (full) or only names the attributes that changed (notice). The specification may
    # add operations; do not match over them exhaustively. +to_s+ is the name of the operation:
    # +FeedAdd+, +Create+, ..., +Unknown+.
    class Operation < Enum
      # Not a SCIM Event.
      UNKNOWN = value("Unknown")
      # The resource joined the event feed (section 2.3.1), it is not necessarily new.
      FEED_ADD = value("FeedAdd")
      # The resource left the event feed (section 2.3.2), it was not necessarily deleted.
      FEED_REMOVE = value("FeedRemove")
      # The resource was created (section 2.4.1).
      CREATE = value("Create")
      # The resource was modified with SCIM PATCH (section 2.4.2).
      PATCH = value("Patch")
      # The resource was replaced with SCIM PUT (section 2.4.3).
      PUT = value("Put")
      # The resource was deleted, and thereby removed from the feed (section 2.4.4).
      DELETE = value("Delete")
      # The resource was activated, for example its account may be logged in to (section 2.4.5).
      ACTIVATE = value("Activate")
      # The resource was deactivated, typically its user may no longer have an active session
      # (section 2.4.6).
      DEACTIVATE = value("Deactivate")
      # An asynchronous SCIM request completed (section 2.5.1.3).
      ASYNC_RESPONSE = value("AsyncResponse")

      # The event type URIs that report this operation, one or, for the provisioning operations
      # with a notice and a full variant, two; none for UNKNOWN.
      def event_types
        KNOWN.filter_map { |operation, uri| uri if operation.equal?(self) }
      end

      # Whether this is one of the provisioning operations of section 2.4, which report a change
      # of the resource at the SCIM service provider.
      def provisioning?
        !(equal?(UNKNOWN) || equal?(FEED_ADD) || equal?(FEED_REMOVE) || equal?(ASYNC_RESPONSE))
      end

      # The operation an event type URI or alias reports, UNKNOWN if it is not a SCIM Event. An
      # Operation is returned as it is. (Unlike Enum.of this reads an event type, not the name of
      # the operation, and does not raise; Operation.from_value reads the name.)
      def self.of(event_type)
        return event_type if event_type.is_a?(self)

        uri = EventTypes.resolve(event_type)
        KNOWN.each { |operation, known| return operation if known == uri }
        UNKNOWN
      end
    end

    # The operations and the event type URIs that report them as pairs, in the order of RFC 9967.
    KNOWN = [
      [Operation::FEED_ADD, EventTypes::SCIM_FEED_ADD],
      [Operation::FEED_REMOVE, EventTypes::SCIM_FEED_REMOVE],
      [Operation::CREATE, EventTypes::SCIM_PROV_CREATE_NOTICE],
      [Operation::CREATE, EventTypes::SCIM_PROV_CREATE_FULL],
      [Operation::PATCH, EventTypes::SCIM_PROV_PATCH_NOTICE],
      [Operation::PATCH, EventTypes::SCIM_PROV_PATCH_FULL],
      [Operation::PUT, EventTypes::SCIM_PROV_PUT_NOTICE],
      [Operation::PUT, EventTypes::SCIM_PROV_PUT_FULL],
      [Operation::DELETE, EventTypes::SCIM_PROV_DELETE],
      [Operation::ACTIVATE, EventTypes::SCIM_PROV_ACTIVATE],
      [Operation::DEACTIVATE, EventTypes::SCIM_PROV_DEACTIVATE],
      [Operation::ASYNC_RESPONSE, EventTypes::SCIM_MISC_ASYNC_RESPONSE]
    ].each(&:freeze).freeze

    # Whether the event type (URI or alias) is one of SCIM Events, i.e. reports a known Operation;
    # unlike EventTypes.scim_event? this does not accept an unknown event type in the SCIM
    # namespace.
    def self.scim_event?(event_type)
      !Operation.of(event_type).equal?(Operation::UNKNOWN)
    end

    # The subject of a SCIM Event (RFC 9967, section 2.1): a SCIM resource named by a +scim+
    # subject identifier. The identifier carries the relative +uri+ of the resource (its resource
    # type endpoint plus its id, for example <tt>/Users/2b2f880af6674ac284bae9381673d462</tt>),
    # the +externalId+ and +id+ of the resource if known, and possibly further attributes of the
    # resource that are unique at the SCIM service provider, such as +userName+.
    #
    # Named +ScimSubject+ so that it does not clash with EasySsf::Subject, the subject of a SET.
    class ScimSubject
      # The +scim+ subject identifier as received.
      attr_reader :identifier

      class << self
        # The SCIM subject of an identifier, +nil+ if the identifier is +nil+ or not of format
        # +scim+.
        def from_identifier(identifier)
          identifier.nil? || !identifier.scim? ? nil : new(identifier)
        end

        # The SCIM subject of a SET's subject, +nil+ if the subject is not a +scim+ identifier
        # (nor a complex subject whose user is one).
        def of(subject)
          subject.nil? ? nil : from_identifier(subject.user_identifier)
        end
      end

      def initialize(identifier)
        @identifier = identifier
      end

      # The relative path of the resource at the SCIM service provider, which RFC 9967 requires;
      # +nil+ if the transmitter left it out nevertheless.
      def uri
        @identifier.claim("uri")
      end

      # The resource type endpoint of the #uri, for example +Users+ or +Groups+; +nil+ if the uri
      # has no such segment.
      def resource_type
        parts = segments
        parts.length < 2 ? nil : parts[-2]
      end

      # The id of the resource: the +id+ attribute of the identifier or, if absent, the last
      # segment of the #uri; +nil+ if there is neither.
      def id
        @identifier.claim("id") || segments.last
      end

      # The +externalId+ of the resource, the identifier the receiver's domain knows it by; +nil+
      # if absent.
      def external_id
        @identifier.claim("externalId")
      end

      # A further attribute of the identifier, such as +userName+; +nil+ if absent or not a
      # non-blank string.
      def attribute(name)
        @identifier.claim(name)
      end

      # All members of the identifier as received, including +format+.
      def claims
        @identifier.claims
      end

      def ==(other)
        other.is_a?(ScimSubject) && other.identifier == @identifier
      end
      alias eql? ==

      def hash
        @identifier.hash
      end

      def inspect
        "#<#{self.class.name} #{@identifier.claims.inspect}>"
      end

      private

      def segments
        path = uri
        return [] if path.nil?

        path.split("?", 2).first.to_s.split("/").reject(&:empty?)
      end
    end

    # A SCIM Event (RFC 9967) of a SET, with typed access to the common payload attributes of
    # section 2.2: the resource as #data in full mode, the modified #attributes in notice mode,
    # and the ETag #version of the resource after the event. The +txn+ that groups the SETs of one
    # transaction is a claim of the EasySsf::EventToken.
    #
    # A SET may carry several SCIM Events; RFC 9967 then has them arise from the same change of
    # the same resource, so they share the #subject.
    class Event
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
