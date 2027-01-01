# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Remembers the DPoP proofs that were used in the memory of this process, each until it is
    # too old to be accepted. A store that is full refuses further proofs until older ones are
    # forgotten, rather than forgetting one that could be used again. Safe for concurrent use.
    class InMemoryDpopProofStore
      include DpopProofStore

      # +clock+ tells the time; +max_proofs+ is how many proofs are remembered at a time.
      #
      # Raises ArgumentError if +max_proofs+ is not positive.
      def initialize(clock: nil, max_proofs: 100_000)
        raise ArgumentError, "max_proofs must be positive" unless max_proofs.positive?

        @clock = clock || -> { Time.now.utc }
        @max_proofs = max_proofs
        @lock = Mutex.new
        @used = {}
        @tidied = nil
      end

      # Implements DpopProofStore.
      #
      # Raises ArgumentError for an empty +proof_id+.
      def first_use?(proof_id, until_time)
        raise ArgumentError, "proof_id must not be empty" if Claims.blank?(proof_id)

        now = @clock.call
        @lock.synchronize do
          # once a second at most, and whenever there is no room
          if @used.length >= @max_proofs || @tidied.nil? || now - @tidied > 1
            @tidied = now
            @used.select! { |_, expiry| expiry > now }
          end
          next false if @used.length >= @max_proofs || @used.key?(proof_id)

          @used[proof_id] = until_time
          true
        end
      end

      # How many proofs are remembered.
      def length
        @lock.synchronize { @used.length }
      end
      alias size length
    end
  end
end
