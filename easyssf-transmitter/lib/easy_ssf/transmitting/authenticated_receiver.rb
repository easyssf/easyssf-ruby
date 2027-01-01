# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The receiver a request comes from.
    #
    # +name+:: the name of the receiver, unique for one transmitter: what its streams belong to.
    # +access+:: what it may do, a ReceiverAccess; +nil+ for a receiver that is known and may do
    #            nothing, which is answered with 403.
    AuthenticatedReceiver = Data.define(:name, :access) do
      def initialize(name:, access: ReceiverAccess::MANAGE)
        super
      end
    end
  end
end
