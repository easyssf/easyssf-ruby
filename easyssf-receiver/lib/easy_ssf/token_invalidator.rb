# frozen_string_literal: true

module EasySsf
  # Implemented by a TokenProvider or Authorizer that caches tokens: +invalidate+ is called when
  # the transmitter rejected the access token (HTTP 401), so that the next token is a new one.
  #
  # An optional capability: the library asks <tt>respond_to?(:invalidate)</tt>, see
  # EasySsf.invalidate_token, so include this module only in a class that defines the method.
  module TokenInvalidator
    # Forgets the cached token.
    def invalidate
      raise NotImplementedError, "#{self.class} does not implement invalidate"
    end
  end
end
