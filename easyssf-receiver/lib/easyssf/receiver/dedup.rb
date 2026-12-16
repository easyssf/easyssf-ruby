# frozen_string_literal: true

# De-duplication of SETs by +jti+: the JtiDedupStore protocol and its in-memory implementation.
# A SET is claimed before its handlers run, so that a redelivery of a handled SET is skipped and
# a SET another instance is handling is left alone.
module EasySsf
  # The lease of a claim by default: 60 seconds.
  DEFAULT_DEDUP_LEASE = 60

  # What a store knows about a SET when it is claimed.
  class JtiClaimState < Enum
    # Not seen before, or abandoned by a crashed instance: the caller handles the SET.
    GRANTED = value("granted")
    # Another instance is handling the SET right now: neither handle nor acknowledge it.
    IN_PROGRESS = value("in-progress")
    # The SET was handled before: acknowledge it, do not handle it again.
    PROCESSED = value("processed")
  end

  # The answer of a JtiDedupStore to a claim and, for a granted claim, the token that fences it
  # against a later take-over of the same SET.
  #
  # +state+ is what the store knows about the SET (a JtiClaimState), +token+ a value the store
  # chooses for a granted claim, for example the time of the claim; 0 if not given.
  JtiClaim = Data.define(:state, :token) do
    def initialize(state:, token: 0)
      super(state: JtiClaimState.of(state), token: token)
    end

    # Whether the claim was granted: the caller handles the SET.
    def granted?
      state.equal?(JtiClaimState::GRANTED)
    end
  end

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

  # A JtiDedupStore that remembers a bounded number of SETs in memory, evicting the oldest first.
  # Its content is lost on restart and not shared between instances, so the in-progress state
  # only matters when the same SET arrives twice while a handler of this instance still runs.
  #
  # Safe for concurrent use: a Mutex guards the entries, every method is atomic.
  class InMemoryJtiDedupStore
    include JtiDedupStore

    # An entry: +:in_progress+ or +:processed+, since when (a Time), and the token of the claim.
    Known = Struct.new(:state, :since, :token) do
      def holds?(claim)
        state == :in_progress && token == claim.token
      end
    end
    private_constant :Known

    # +capacity+ is how many SETs to remember, at least one; +lease+ how long a claim is held in
    # seconds, DEFAULT_DEDUP_LEASE if +nil+ or not positive, longer than the longest handler;
    # +clock+ the clock that measures the age of a claim, SYSTEM_CLOCK by default.
    def initialize(capacity, lease: nil, clock: nil)
      @capacity = [1, capacity].max
      @lease = lease.nil? || lease <= 0 ? DEFAULT_DEDUP_LEASE : lease
      @clock = clock.nil? ? SYSTEM_CLOCK : clock
      @lock = Mutex.new
      @entries = {} # oldest first
      @next_token = 0
    end

    # The number of SETs remembered.
    def size
      @lock.synchronize { @entries.size }
    end
    alias length size

    # Grants the claim unless the SET was processed or is in progress within the lease; an
    # abandoned claim is taken over, with a token of its own.
    def claim(token)
      key = token.idempotency_key
      @lock.synchronize do
        existing = @entries[key]
        next grant(key) if existing.nil?
        next JtiClaim.new(state: JtiClaimState::PROCESSED) if existing.state == :processed
        # abandoned: taken over, with a token of its own
        next grant(key) if existing.since + @lease <= @clock.call

        JtiClaim.new(state: JtiClaimState::IN_PROGRESS)
      end
    end

    # Records the success of the claim unless it was taken over; an evicted claim is recorded
    # anyway.
    def processed(token, claim)
      key = token.idempotency_key
      @lock.synchronize do
        existing = @entries[key]
        # the claim may have been evicted meanwhile: record the success anyway
        next false unless existing.nil? || existing.holds?(claim)

        put(key, :processed, claim.token)
        true
      end
    end

    # Forgets the SET if the claim still holds it.
    def forget(token, claim)
      key = token.idempotency_key
      @lock.synchronize do
        existing = @entries[key]
        @entries.delete(key) if !existing.nil? && existing.holds?(claim)
      end
      nil
    end

    # Starts the age of the claim over, keeping its token; +nil+ if it was taken over.
    def renew(token, claim)
      key = token.idempotency_key
      @lock.synchronize do
        existing = @entries[key]
        next nil if !existing.nil? && !existing.holds?(claim)

        # an evicted claim is restored, as processed records it as well
        put(key, :in_progress, claim.token)
        claim
      end
    end

    def inspect
      "#<#{self.class.name} capacity=#{@capacity} lease=#{@lease} size=#{size}>"
    end

    private

    # Called with the lock held.
    def put(key, state, token)
      @entries.delete(key)
      @entries[key] = Known.new(state, @clock.call, token)
      @entries.shift while @entries.size > @capacity
    end

    # Called with the lock held.
    def grant(key)
      @next_token += 1
      put(key, :in_progress, @next_token)
      JtiClaim.new(state: JtiClaimState::GRANTED, token: @next_token)
    end
  end
end
