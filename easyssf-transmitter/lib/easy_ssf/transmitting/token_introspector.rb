# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Asks an authorization server about an access token. A duck type: anything that responds
    # to +call+, a Proc as well; HttpTokenIntrospector asks over HTTP.
    module TokenIntrospector
      # The introspection response for the token (RFC 7662, section 2.2), a Hash with String
      # keys; raises if the call failed.
      def call(token)
        raise NotImplementedError, "#{self.class.name} does not implement call(token)"
      end
    end
  end
end
