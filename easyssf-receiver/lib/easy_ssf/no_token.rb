# frozen_string_literal: true

module EasySsf
  # A TokenProvider (and Authorizer) for transmitters whose endpoints need no authentication.
  class NoToken
    include TokenProvider
    include Authorizer

    # +nil+: no token.
    def access_token
      nil
    end

    # Changes nothing.
    def authorize(_request)
      nil
    end

    def inspect
      "NoToken()"
    end
  end
end
