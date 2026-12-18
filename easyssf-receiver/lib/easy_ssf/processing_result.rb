# frozen_string_literal: true

module EasySsf
  # What Processor#process returns for a valid SET: the +outcome+ (a ProcessingOutcome) and the
  # verified +token+ (an EventToken). Anything else is raised.
  ProcessingResult = Data.define(:outcome, :token) do
    def initialize(outcome:, token:)
      super(outcome: ProcessingOutcome.of(outcome), token: token)
    end

    # Whether the SET was handled by all handlers.
    def handled?
      outcome.equal?(ProcessingOutcome::HANDLED)
    end

    # Whether the SET was processed before and has been skipped.
    def duplicate?
      outcome.equal?(ProcessingOutcome::DUPLICATE)
    end
  end
end
