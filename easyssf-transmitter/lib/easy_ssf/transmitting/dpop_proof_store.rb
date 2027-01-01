# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Remembers the DPoP proofs that were used, each until it is too old to be accepted, so that
    # a proof that was overheard opens nothing a second time (RFC 9449, section 11.1). Several
    # nodes need one store for all of them; InMemoryDpopProofStore is for one process. A duck
    # type.
    module DpopProofStore
      # Whether the proof is used for the first time, and remembers it until the given Time.
      # +false+ also for a proof that cannot be remembered: it is refused then.
      def first_use?(proof_id, until_time)
        raise NotImplementedError, "#{self.class.name} does not implement first_use?(proof_id, until_time)"
      end
    end
  end
end
