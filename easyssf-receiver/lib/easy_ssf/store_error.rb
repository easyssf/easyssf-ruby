# frozen_string_literal: true

module EasySsf
  # The dedup store failed.
  class StoreError < Error
    # +cause+ is the error of the store.
    def initialize(cause)
      @cause = cause
      super("the dedup store failed: #{cause&.message}")
    end
  end
end
