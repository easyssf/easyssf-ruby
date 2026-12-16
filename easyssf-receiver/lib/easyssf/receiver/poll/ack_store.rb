# frozen_string_literal: true

module EasySsf
  # What the poller owes the transmitter for a SET it fetched (RFC 8936, section 2.2): an
  # acknowledgement that the SET was received and handled, or an error that it was rejected, which
  # goes into the +setErrs+ member of the next poll request. Build one with PendingAck.ack or
  # PendingAck.ack_error.
  #
  # +jti+:: the identifier of the SET.
  # +error+:: the error code of a rejected SET (+invalid_request+, ...), +nil+ for an
  #           acknowledgement.
  # +description+:: describes the error, +nil+ if there is nothing to say.
  PendingAck = Data.define(:jti, :error, :description) do
    # The acknowledgement of a handled SET.
    def self.ack(jti)
      new(jti: jti)
    end

    # The report of a rejected SET.
    def self.ack_error(jti, code, description)
      new(jti: jti, error: code, description: description)
    end

    def initialize(jti:, error: nil, description: nil)
      error = nil if Claims.blank?(error)
      description = nil if Claims.blank?(description)
      super
    end

    # Whether this reports an error rather than acknowledging the SET.
    def error?
      !error.nil?
    end
  end

  # Keeps the acknowledgements and error reports the poller owes a transmitter until a poll
  # request has carried them (RFC 8936, section 2.4: they ride on the next request). The
  # InMemoryPollAckStore loses them when the application stops, so a SET handled but not yet
  # acknowledged is delivered again after a restart and skipped as a duplicate. A durable
  # implementation acknowledges it with the first poll after the restart instead.
  #
  # Entries are kept per transmitter, identified by its issuer, because a +jti+ is only unique
  # per issuer and a store may serve several transmitters.
  #
  # The methods are called from the thread of the poller and from whoever calls Poller#poll_now,
  # Poller#stop or Poller#pending_ack_count: an implementation is safe for concurrent use.
  module PollAckStore
    # Records an acknowledgement or error report (a PendingAck). Recording the same +jti+ again
    # does nothing.
    def record(issuer, ack)
      raise NotImplementedError, "#{self.class.name} does not implement record"
    end

    # Lists the acknowledgements and error reports waiting for the transmitter, oldest first, at
    # most +limit+; a negative limit lists all.
    def pending(issuer, limit)
      raise NotImplementedError, "#{self.class.name} does not implement pending"
    end

    # Removes entries the transmitter has received (+jtis+, an Array of the identifiers); a +jti+
    # that is not waiting is ignored.
    def remove(issuer, jtis)
      raise NotImplementedError, "#{self.class.name} does not implement remove"
    end

    # The number of entries waiting for the transmitter.
    def size(issuer)
      raise NotImplementedError, "#{self.class.name} does not implement size"
    end
  end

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
