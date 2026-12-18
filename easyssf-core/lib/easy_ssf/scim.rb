# frozen_string_literal: true

module EasySsf
  # SCIM Events (RFC 9967): the operations, the scim subject (a SCIM resource named by its +uri+,
  # +id+ and +externalId+) and typed access to the +attributes+ and +data+ members of the payload.
  # The port of +ssf/scim+ of the Go port and of +org.easyssf.core.scim+.
  module Scim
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
  end
end
