# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Asks several authenticators in order; what ReceiverAuthenticator.any_of returns.
    class AnyOfAuthenticator
      include ReceiverAuthenticator

      # +authenticators+ are asked in their order.
      def initialize(authenticators)
        @authenticators = authenticators.dup.freeze
        freeze
      end

      # Implements ReceiverAuthenticator: the receiver the first authenticator that knows the
      # credentials names. If none knows them and one refused them as not valid, that refusal
      # is raised.
      def authenticate(issuer, request)
        refusal = nil
        @authenticators.each do |authenticator|
          receiver = authenticator.authenticate(issuer, request)
          return receiver unless receiver.nil?
        rescue InvalidTokenError => e
          refusal ||= e
        end
        raise refusal unless refusal.nil?

        nil
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} #{@authenticators.map(&:inspect).join(", ")}>"
      end
    end
  end
end
