# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Keeps what transmitters know of their receivers, by issuer and name. Every operation names
    # the issuer: a receiver and a client are known for their transmitter only.
    # InMemoryReceiverRegistrationStore keeps them for one process. A duck type.
    module ReceiverRegistrationStore
      # Keeps the registration, in place of the one with its name.
      #
      # Raises ArgumentError if another receiver of the transmitter is that client already.
      def save(issuer, registration)
        raise NotImplementedError, "#{self.class.name} does not implement save(issuer, registration)"
      end

      # The registration of the receiver of that name, +nil+ if it is not registered.
      def find(issuer, name)
        raise NotImplementedError, "#{self.class.name} does not implement find(issuer, name)"
      end

      # The registration of the receiver that is the client, +nil+ if there is none.
      def find_by_client_id(issuer, client_id)
        raise NotImplementedError, "#{self.class.name} does not implement find_by_client_id(issuer, client_id)"
      end

      # The registrations of a transmitter.
      def all(issuer)
        raise NotImplementedError, "#{self.class.name} does not implement all(issuer)"
      end

      # Removes a registration; whether there was one.
      def delete(issuer, name)
        raise NotImplementedError, "#{self.class.name} does not implement delete(issuer, name)"
      end
    end
  end
end
