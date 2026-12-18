# frozen_string_literal: true

module EasySsf
  # A TokenProvider (and Authorizer) that always sends the same token, for transmitters that hand
  # out long-lived tokens.
  class FixedToken
    include TokenProvider
    include Authorizer

    # +token+ is the access token; +nil+ or <tt>""</tt> for none.
    def initialize(token)
      @token = token.nil? || token.to_s.empty? ? nil : token.to_s.dup.freeze
      freeze
    end

    # The fixed token, +nil+ if there is none.
    def access_token
      @token
    end

    # Sets the fixed token as bearer token, nothing if there is none.
    def authorize(request)
      request.headers["Authorization"] = "Bearer #{@token}" unless @token.nil?
      nil
    end

    # Without the token.
    def inspect
      "FixedToken(...)"
    end
  end
end
