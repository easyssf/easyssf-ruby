# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What an operation is done to. A member is +nil+ where the operation is about more than one
    # of its kind: looking at all streams of a transmitter names no receiver and no stream.
    #
    # +issuer+:: the issuer of the transmitter, which is the tenant where an application has
    #            several.
    # +receiver+:: the name of the receiver the stream or the entry belongs to.
    # +stream_id+:: the identifier of the stream.
    AuthorizationContext = Data.define(:issuer, :receiver, :stream_id) do
      def initialize(issuer:, receiver: nil, stream_id: nil)
        super
      end
    end
  end
end
