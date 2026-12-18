# frozen_string_literal: true

module EasySsf
  # What happened to a valid SET.
  class ProcessingOutcome < Enum
    # The SET was handled by all handlers.
    HANDLED = value("handled")
    # The SET was processed before and has been skipped.
    DUPLICATE = value("duplicate")
  end
end
