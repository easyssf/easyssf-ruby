# frozen_string_literal: true

module EasySsf
  # Provides the access token the receiver authenticates with when it calls the stream management
  # and poll endpoints of the transmitter. Implement it to obtain the token in another way than
  # the built-in ones: NoToken, FixedToken and ClientCredentialsTokenProvider. A provider that
  # also implements TokenInvalidator (responds to +invalidate+) is told when the transmitter
  # rejected the token.
  #
  # A duck type: anything that responds to +access_token+ is a token provider. It is used by
  # several threads at once.
  module TokenProvider
    # The token to send as bearer token, +nil+ (or <tt>""</tt>) to call the transmitter without
    # authentication.
    #
    # Raises TransmitterUnavailableError if the token could not be obtained.
    def access_token
      raise NotImplementedError, "#{self.class} does not implement access_token"
    end
  end
end
