# frozen_string_literal: true

module EasySsf
  # A store that cannot keep every issuer and says which, so that the receiver asks when it
  # starts and not with the first SET: a database store whose column has a length, for instance.
  # Optional for a JtiDedupStore and a PollAckStore; the receiver asks a store that responds to
  # +require_storable_issuer+.
  module StorableIssuerChecker
    # Raises if the store cannot keep rows of that issuer, with a message that says why and does
    # not quote the issuer.
    def require_storable_issuer(issuer)
      raise NotImplementedError, "#{self.class.name} does not implement require_storable_issuer(issuer)"
    end
  end
end
