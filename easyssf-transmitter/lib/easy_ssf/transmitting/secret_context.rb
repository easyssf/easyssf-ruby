# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What a secret belongs to: the +issuer+ of the transmitter, the name of the +receiver+ of
    # the stream and the +stream_id+. None of them may be empty.
    SecretContext = Data.define(:issuer, :receiver, :stream_id) do
      def initialize(issuer:, receiver:, stream_id:)
        { issuer: issuer, receiver: receiver, stream_id: stream_id }.each do |name, value|
          raise ArgumentError, "#{name} must not be empty" if Claims.blank?(value)
        end
        super
      end
    end
  end
end
