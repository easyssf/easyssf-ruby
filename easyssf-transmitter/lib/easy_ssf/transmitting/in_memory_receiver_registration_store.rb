# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Registrations by issuer and name, in the memory of this process. Safe for concurrent use.
    class InMemoryReceiverRegistrationStore
      include ReceiverRegistrationStore

      def initialize
        @lock = Mutex.new
        @registrations = {}
      end

      # Implements ReceiverRegistrationStore.
      def save(issuer, registration)
        issuer = normal(issuer)
        @lock.synchronize do
          other = by_client_id(issuer, registration.client_id)
          if !other.nil? && other.name != registration.name
            raise ArgumentError, "the client #{registration.client_id} is the receiver #{other.name} already"
          end

          @registrations[[issuer, registration.name]] = registration
        end
        nil
      end

      # Implements ReceiverRegistrationStore.
      def find(issuer, name)
        @lock.synchronize { @registrations[[normal(issuer), name]] }
      end

      # Implements ReceiverRegistrationStore.
      def find_by_client_id(issuer, client_id)
        @lock.synchronize { by_client_id(normal(issuer), client_id) }
      end

      # Implements ReceiverRegistrationStore.
      def all(issuer)
        issuer = normal(issuer)
        @lock.synchronize { @registrations.filter_map { |(owner, _), registration| registration if owner == issuer } }
      end

      # Implements ReceiverRegistrationStore.
      def delete(issuer, name)
        @lock.synchronize { !@registrations.delete([normal(issuer), name]).nil? }
      end

      private

      def normal(issuer)
        issuer.to_s.sub(%r{/+\z}, "")
      end

      # with the lock held
      def by_client_id(issuer, client_id)
        return nil if Claims.blank?(client_id)

        @registrations.each { |(owner, _), found| return found if owner == issuer && found.client_id == client_id }
        nil
      end
    end
  end
end
