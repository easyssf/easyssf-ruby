# frozen_string_literal: true

require "openssl"

module EasySsf
  module Transmitting
    # Knows one receiver by one fixed bearer token, compared in constant time.
    class FixedTokenAuthenticator
      include ReceiverAuthenticator

      # +name+ is the name of the receiver, +token+ its access token, +access+ what it may do,
      # everything by default; +issuer+ the transmitter the token is for, +nil+ for any, where
      # there is one transmitter.
      #
      # Raises ArgumentError if the name or the token is empty.
      def initialize(name, token, access: ReceiverAccess::MANAGE, issuer: nil)
        if Claims.blank?(name) || Claims.blank?(token)
          raise ArgumentError, "a receiver with a fixed token needs a name and a token"
        end

        @receiver = AuthenticatedReceiver.new(name: name, access: access.nil? ? nil : ReceiverAccess.of(access))
        @digest = OpenSSL::Digest::SHA256.digest(token)
        @issuer = Claims.blank?(issuer) ? nil : issuer.sub(%r{/+\z}, "")
        freeze
      end

      # Implements ReceiverAuthenticator.
      def authenticate(issuer, request)
        return nil unless @issuer.nil? || issuer.to_s.sub(%r{/+\z}, "") == @issuer

        token = request.bearer_token
        # on digests, as the lengths may differ
        !token.nil? && OpenSSL.secure_compare(OpenSSL::Digest::SHA256.digest(token), @digest) ? @receiver : nil
      end

      # Never the token.
      def inspect
        "#<#{self.class.name} #{@receiver.name.inspect} access=#{@receiver.access}>"
      end
    end
  end
end
