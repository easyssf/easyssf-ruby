# frozen_string_literal: true

require "time"

module EasySsf
  module Testing
    # A clock that only moves when a test moves it; a +clock:+ for stores and pollers. Safe for
    # concurrent use: the test thread moves it while the threads of the receiver read it.
    #
    #   clock = EasySsf::Testing::ManualClock.new
    #   store = EasySsf::InMemoryJtiDedupStore.new(100, 300, clock: clock)
    #   clock.advance(360)
    class ManualClock
      # +now+ is the time the clock starts at, 2026-01-01T00:00:00Z if +nil+.
      def initialize(now = nil)
        @mutex = Mutex.new
        @now = (now || Time.utc(2026, 1, 1)).utc
      end

      # The current time of the clock (a Time in UTC).
      def call
        @mutex.synchronize { @now }
      end

      # The current time of the clock (a Time in UTC).
      def now
        call
      end

      # Moves the clock forward by +seconds+ (a Numeric) and returns the new time.
      def advance(seconds)
        @mutex.synchronize { @now += seconds }
      end

      # Sets the clock to the given time.
      def set(now)
        @mutex.synchronize { @now = now.utc }
        nil
      end

      def inspect
        "#<#{self.class.name} #{call.iso8601}>"
      end
    end
  end
end
