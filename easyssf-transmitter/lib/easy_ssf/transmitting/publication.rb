# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What became of an event that was published.
    #
    # +txn+:: the transaction id of its SETs (RFC 8417, section 2.2).
    # +queued+:: the stream identifier and the +jti+ of each SET that was queued, as pairs.
    # +duplicates+:: the streams that had the SET already, by its idempotency key.
    Publication = Data.define(:txn, :queued, :duplicates) do
      def initialize(txn:, queued:, duplicates: [])
        super(txn: txn, queued: queued.map(&:freeze).freeze, duplicates: duplicates.dup.freeze)
      end
    end
  end
end
