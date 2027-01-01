# frozen_string_literal: true

module EasySsf
  # The dedup store failed.
  class StoreError < Error
    # +cause+ is the error of the store.
    def initialize(cause)
      @cause = cause
      # by its type: a store quotes what the database said, the key of a row for instance
      super("the dedup store failed: #{cause.nil? ? "unknown" : Uris.type_name(cause)}")
    end
  end
end
