# frozen_string_literal: true

module EasySsf
  # A JtiDedupStore that remembers a bounded number of SETs in memory, evicting the oldest first.
  # Its content is lost on restart and not shared between instances, so the in-progress state
  # only matters when the same SET arrives twice while a handler of this instance still runs.
  #
  # The entries are keyed by the issuer and the +jti+ as a pair (EventToken#identity), not by
  # their joined text, so that no two SETs of different transmitters share an entry.
  #
  # The capacity bounds the memory, and with it what the store can promise: the oldest entry is
  # evicted whatever its state, as in the other easyssf libraries. A SET that is evicted and
  # delivered again is handled again, and one whose handlers still run when its claim is evicted
  # may be handled by two threads at once, if it is delivered again meanwhile. An entry is
  # evicted once +capacity+ other SETs were added after it, one with a capacity of 1: choose a
  # capacity (10000 with <tt>dedup.capacity</tt>) well above the SETs received in the time a
  # handler runs and in the time a transmitter may deliver a SET again, and keep the handlers
  # idempotent, as they have to be in any case.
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
      key = token.identity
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
      key = token.identity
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
      key = token.identity
      @lock.synchronize do
        existing = @entries[key]
        @entries.delete(key) if !existing.nil? && existing.holds?(claim)
      end
      nil
    end

    # Starts the age of the claim over, keeping its token; +nil+ if it was taken over.
    def renew(token, claim)
      key = token.identity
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
