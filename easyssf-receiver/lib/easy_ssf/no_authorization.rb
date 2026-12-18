# frozen_string_literal: true

module EasySsf
  # An Authorizer that changes nothing: for transmitters whose endpoints need no authentication.
  class NoAuthorization
    include Authorizer

    # Changes nothing.
    def authorize(_request)
      nil
    end
  end
end
