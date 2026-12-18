# frozen_string_literal: true

module EasySsf
  module Testing
    # Raised by +eventually+ and +during+ when Minitest is not loaded; with Minitest they raise
    # <tt>Minitest::Assertion</tt>, so that the test fails instead of erroring.
    class AssertionError < StandardError; end
  end
end
