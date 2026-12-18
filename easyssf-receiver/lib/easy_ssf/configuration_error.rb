# frozen_string_literal: true

module EasySsf
  # A receiver configuration is invalid; lists every failure, each prefixed with the key of the
  # setting, so that a user fixes them all at once.
  class ConfigurationError < Error
    # What is wrong, one entry per failure.
    attr_reader :failures

    def initialize(failures)
      @failures = Array(failures).dup.freeze
      super("the SSF receiver configuration is invalid:\n  #{@failures.join("\n  ")}")
    end
  end
end
