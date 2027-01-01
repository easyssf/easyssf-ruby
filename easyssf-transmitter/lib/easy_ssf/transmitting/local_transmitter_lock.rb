# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A lock within one process, which is all a transmitter that keeps its state in memory
    # needs. A lock whose holder did not give it back is free after its lease. Safe for
    # concurrent use.
    class LocalTransmitterLock
      include TransmitterLock

      def initialize
        @mutex = Mutex.new
        @holders = {}
      end

      # Implements TransmitterLock.
      #
      # Raises ArgumentError for an empty name or holder, or a lease that is not positive.
      def try_acquire(name, holder, lease)
        if Claims.blank?(name) || Claims.blank?(holder) || !lease.positive?
          raise ArgumentError, "a lock needs a name, a holder and a lease that is positive"
        end

        now = Time.now
        @mutex.synchronize do
          held = @holders[name]
          next false if !held.nil? && held[0] != holder && held[1] > now

          @holders[name] = [holder, now + lease]
          true
        end
      end

      # Implements TransmitterLock.
      def release(name, holder)
        @mutex.synchronize { @holders.delete(name) if @holders[name]&.first == holder }
        nil
      end
    end
  end
end
