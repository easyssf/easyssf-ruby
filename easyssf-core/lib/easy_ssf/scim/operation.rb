# frozen_string_literal: true

module EasySsf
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
  end
end
