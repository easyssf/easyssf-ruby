# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The lock the streams of a transmitter are changed under, in this process: a change waits
    # for it a while and is refused if it does not get it, and the drainer only tries. Not
    # reentrant. A store in a database would bring a lock among the nodes of an application,
    # which is not part of this proof of concept.
    class StreamsLock
      def initialize
        @mutex = Mutex.new
        @free = ConditionVariable.new
        @held = false
      end

      # Takes the lock, waiting for it for +timeout+ seconds at most; whether it was taken.
      def acquire(timeout)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        @mutex.synchronize do
          while @held
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            return false unless remaining.positive?

            @free.wait(@mutex, remaining)
          end
          @held = true
        end
      end

      # Takes the lock if it is free; whether it was taken.
      def try_acquire
        @mutex.synchronize { @held ? false : (@held = true) }
      end

      # Gives the lock back.
      def release
        @mutex.synchronize do
          @held = false
          @free.signal
        end
        nil
      end
    end
  end
end
