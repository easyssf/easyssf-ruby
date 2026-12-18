# frozen_string_literal: true

module EasySsf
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
end
