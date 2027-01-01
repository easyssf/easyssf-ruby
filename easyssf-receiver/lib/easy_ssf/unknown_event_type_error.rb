# frozen_string_literal: true

module EasySsf
  # A configuration maps something to an action that is no event type. It names the entry, so
  # that an integration can say which of its settings is wrong. An ArgumentError, Python's
  # +ValueError+.
  class UnknownEventTypeError < ArgumentError
    # The key of the entry, as the configuration has it.
    attr_reader :event_type
    # The action the entry maps it to, as the configuration has it.
    attr_reader :action

    # +event_type+ is the key of the entry, +action+ what it is mapped to.
    def initialize(event_type, action)
      super("#{event_type.inspect} is no event type: neither the URI of one nor an alias")
      @event_type = event_type
      @action = action
    end
  end
end
