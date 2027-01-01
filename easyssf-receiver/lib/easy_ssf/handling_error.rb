# frozen_string_literal: true

module EasySsf
  # One or more handlers failed; the SET must be delivered again.
  class HandlingError < Error
    # The name of the first handler that failed, see EasySsf.handler_name.
    attr_reader :handler
    # How many handlers failed, at least one.
    attr_reader :failed

    # +handler+ is the name of the first handler that failed, +cause+ its error, +failed+ how many
    # handlers failed.
    def initialize(handler, cause, failed = 1)
      @handler = handler
      @cause = cause
      @failed = failed
      # by its type: what a handler raises may quote what it called
      super("#{failed} handler(s) failed for the SET, the first (#{handler}) with: " \
            "#{cause.nil? ? "unknown" : Uris.type_name(cause)}")
    end
  end
end
