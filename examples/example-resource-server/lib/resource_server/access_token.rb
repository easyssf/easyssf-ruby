# frozen_string_literal: true

module ResourceServer
  # The claims of a validated access token.
  class AccessToken
    # The verified claims, a frozen Hash with String keys.
    attr_reader :claims

    # +claims+ are the verified claims.
    def initialize(claims)
      @claims = claims.dup.freeze
      freeze
    end

    # A string claim, +nil+ if absent or not a string.
    def string(claim)
      EasySsf::Claims.string_member(@claims, claim)
    end

    # A numeric date claim (+iat+, +exp+) as a Time in UTC, +nil+ if absent.
    def time(claim)
      seconds = EasySsf::Claims.as_int(@claims[claim])
      seconds.nil? ? nil : Time.at(seconds).utc
    end

    # The claims the revocation check of the receiver reads, an EasySsf::TokenClaims.
    def token_claims
      EasySsf::TokenClaims.new(issuer: string("iss"), subject: string("sub"), session_id: string("sid"),
                               issued_at: time("iat"))
    end

    def inspect
      "#<#{self.class.name} sub=#{string("sub").inspect} sid=#{string("sid").inspect}>"
    end
  end
end
