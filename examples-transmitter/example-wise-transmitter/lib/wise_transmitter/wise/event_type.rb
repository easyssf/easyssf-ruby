# frozen_string_literal: true

module WiseTransmitter
  module Wise
    # An event type of the profile.
    #
    # +name+:: its name in the profile, +workload-disabled+, which is the end of its URI.
    # +scope+:: what it is about, Wise::WORKLOAD or Wise::TRUST_DOMAIN.
    # +required+:: the members the payload has to have, besides +event_timestamp+.
    EventType = Data.define(:name, :scope, :required) do
      # The URI of the event type.
      def uri
        Wise::NAMESPACE + name
      end

      # The alias the event type has as one of the family: +WiseWorkloadDisabled+.
      def alias_name
        Wise.register.alias_of(name)
      end

      # Whether the event is about a workload, and not about the trust domain as a whole.
      def about_a_workload?
        scope == Wise::WORKLOAD
      end
    end
  end
end
