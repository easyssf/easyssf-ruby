# frozen_string_literal: true

module EasySsf
  module Testing
    # Raised by +eventually+ and +during+ when Minitest is not loaded; with Minitest they raise
    # <tt>Minitest::Assertion</tt>, so that the test fails instead of erroring.
    class AssertionError < StandardError; end

    # Waiting for a condition in tests of threaded code, the +Eventually+ of the Java and .NET
    # tests. The methods are module functions of EasySsf::Testing
    # (<tt>EasySsf::Testing.eventually { ... }</tt>) and this module can be included into a test
    # class (<tt>include EasySsf::Testing::Waiting</tt>).
    module Waiting
      POLL_INTERVAL = 0.01
      private_constant :POLL_INTERVAL

      # Waits until the block returns a truthy value, calling it every 10 milliseconds for at
      # most +timeout+ seconds. Fails with +what+ if it does not hold in time.
      #
      # Raises <tt>Minitest::Assertion</tt> (AssertionError without Minitest) when the timeout passes.
      def eventually(timeout: 5.0, what: "the condition")
        raise ArgumentError, "eventually needs a block, the condition" unless block_given?

        deadline = Waiting.monotonic + timeout
        until yield
          Waiting.fail_with("Timed out waiting for: #{what}") if Waiting.monotonic > deadline
          sleep(POLL_INTERVAL)
        end
        nil
      end

      # Checks that the block keeps returning a truthy value for +duration+ seconds, calling it
      # every 10 milliseconds. Fails with +what+ otherwise.
      #
      # Raises <tt>Minitest::Assertion</tt> (AssertionError without Minitest) when the condition
      # stops holding.
      def during(duration: 0.2, what: "the condition")
        raise ArgumentError, "during needs a block, the condition" unless block_given?

        deadline = Waiting.monotonic + duration
        while Waiting.monotonic < deadline
          Waiting.fail_with("Stopped holding: #{what}") unless yield
          sleep(POLL_INTERVAL)
        end
        nil
      end

      # :nodoc:
      def self.monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      # :nodoc:
      def self.fail_with(message)
        raise (defined?(::Minitest::Assertion) ? ::Minitest::Assertion : AssertionError), message
      end
    end
  end

  Testing.extend(Testing::Waiting)
end
