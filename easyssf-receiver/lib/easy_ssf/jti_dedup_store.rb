# frozen_string_literal: true

# De-duplication of SETs by +jti+: the JtiDedupStore protocol and its in-memory implementation.
# A SET is claimed before its handlers run, so that a redelivery of a handled SET is skipped and
# a SET another instance is handling is left alone.
module EasySsf
  # The lease of a claim by default: 60 seconds.
  DEFAULT_DEDUP_LEASE = 60

  # Remembers which SETs were processed, so that a redelivery of a handled SET is skipped and a
  # SET another instance is handling is left alone. It does not make handling exactly once: an
  # instance that dies after a handler ran and before #processed hands the SET to the next
  # instance after the lease, which is why handlers are idempotent. Implement it to back it with
  # a shared or durable store.
  #
  # A SET is claimed before its handlers run and marked processed once they succeeded. In between
  # it is in progress: another instance of the application that receives the same SET then
  # neither handles nor acknowledges it, and leaves it to the transmitter's redelivery. An
  # instance that crashes mid-processing leaves the claim behind, so a claim older than the
  # store's lease counts as abandoned and the next instance takes the SET over.
  #
  # A granted claim carries a token that fences it: #processed, #forget and #renew only act on
  # the claim with that token. An instance whose handlers outlived the lease therefore neither
  # completes nor deletes the claim of the instance that took the SET over; the SET belongs to
  # the new holder, and #processed returns +false+ so that the late instance does not acknowledge
  # the SET either: the acknowledgement is the new holder's, with the record of the success. An
  # instance whose handlers may run longer than the lease renews its claim meanwhile.
  #
  # A store is used by several threads at once. A failure of the store raises; the processor
  # reports it as a StoreError.
  module JtiDedupStore
    # Atomically records that the caller is about to handle the SET (an EventToken), unless it
    # was handled before or is being handled by another instance. Returns a JtiClaim.
    def claim(token)
      raise NotImplementedError, "#{self.class.name} does not implement claim(token)"
    end

    # Records that the handlers of a claimed SET succeeded and returns +true+. Does nothing and
    # returns +false+ if the claim was taken over meanwhile, because the handlers outlived the
    # lease: the SET then belongs to the instance that took it over, and the caller leaves it to
    # that instance to acknowledge.
    def processed(token, claim)
      raise NotImplementedError, "#{self.class.name} does not implement processed(token, claim)"
    end

    # Forgets the given SET again, because handling it failed and it is expected to be delivered
    # once more. Does nothing if the claim was taken over meanwhile.
    def forget(token, claim)
      raise NotImplementedError, "#{self.class.name} does not implement forget(token, claim)"
    end

    # Extends the claim of a SET whose handlers are still running: its age starts over, so it
    # does not count as abandoned after the lease. Returns the claim to use from now on, as a
    # store may give a renewed claim a new token, or +nil+ if the claim was taken over, the SET
    # then belongs to the instance that took it over. A store that does not renew returns the
    # claim as it is, which leaves the lease as the bound for the handlers.
    def renew(token, claim)
      raise NotImplementedError, "#{self.class.name} does not implement renew(token, claim)"
    end
  end
end
