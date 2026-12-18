# frozen_string_literal: true

module EasySsf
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
end
