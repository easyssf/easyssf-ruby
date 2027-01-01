# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Tells which receiver is calling which transmitter and what it may do there, from the
    # request. It is asked with the issuer that is called: a token for one tenant is not a token
    # for another. A duck type; FixedTokenAuthenticator and JwtAccessTokenAuthenticator are the
    # two of this library, ReceiverAuthenticator.any_of asks several.
    module ReceiverAuthenticator
      # The receiver of the request (an AuthenticatedReceiver), +nil+ for credentials this
      # authenticator does not know, which is answered with 401 unless another one knows them.
      #
      # Raises InvalidTokenError if the credentials are of this authenticator's kind and not
      # valid.
      def authenticate(issuer, request)
        raise NotImplementedError, "#{self.class.name} does not implement authenticate(issuer, request)"
      end

      # An authenticator that asks the given ones in order and takes the first answer. One that
      # refuses credentials as not valid ends it only if no later one knows them.
      def self.any_of(*authenticators)
        AnyOfAuthenticator.new(authenticators.flatten)
      end
    end
  end
end
