# frozen_string_literal: true

module EasySsf
  # A family of event types of the application, as a configuration has it.
  #
  # +namespace+:: what the URIs of its event types begin with.
  # +event_types+:: the names of its event types, as they end their URIs; each gets the alias
  #                 EventFamily#alias_of makes of it.
  EventFamilySettings = Data.define(:namespace, :event_types) do
    def initialize(namespace:, event_types: [])
      super(namespace: namespace, event_types: Array(event_types).dup.freeze)
    end
  end
end
