# frozen_string_literal: true

module EasySsf
  # A PollAckStore that keeps the pending acknowledgements in memory, in the order they were
  # recorded. Lost when the application stops; the default of the poller. Safe for concurrent use.
  class InMemoryPollAckStore
    include PollAckStore

    def initialize
      @mutex = Mutex.new
      @pending = {}
    end

    # Records the acknowledgement unless one with its +jti+ is waiting already.
    def record(issuer, ack)
      @mutex.synchronize do
        acks = (@pending[issuer] ||= [])
        acks << ack unless acks.any? { |existing| existing.jti == ack.jti }
      end
      nil
    end

    # The waiting acknowledgements, oldest first, at most +limit+; all if the limit is negative.
    def pending(issuer, limit)
      @mutex.synchronize do
        acks = @pending[issuer] || []
        limit.negative? ? acks.dup : acks.first(limit)
      end
    end

    # Removes the acknowledgements with the given +jti+.
    def remove(issuer, jtis)
      removed = jtis.to_a
      @mutex.synchronize do
        @pending[issuer] = @pending[issuer].reject { |ack| removed.include?(ack.jti) } if @pending.key?(issuer)
      end
      nil
    end

    # The number of waiting acknowledgements.
    def size(issuer)
      @mutex.synchronize { (@pending[issuer] || []).size }
    end

    def inspect
      sizes = @mutex.synchronize { @pending.transform_values(&:size) }
      "#<#{self.class.name} #{sizes.inspect}>"
    end
  end
end
