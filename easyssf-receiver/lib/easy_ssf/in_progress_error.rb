# frozen_string_literal: true

module EasySsf
  # Another instance is handling the SET; leave it for a redelivery.
  class InProgressError < Error
    def initialize(message = "the SET is being handled by another instance")
      super
    end
  end
end
