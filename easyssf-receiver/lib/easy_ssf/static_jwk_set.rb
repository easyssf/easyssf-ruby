# frozen_string_literal: true

module EasySsf
  # A JwkSetSource over keys known in advance.
  class StaticJwkSet
    include JwkSetSource

    # The keys, a JwkSet.
    attr_reader :keys

    # +keys+ is the JwkSet, or its JSON object (<tt>{ "keys" => [...] }</tt>) or JSON text.
    #
    # Raises ArgumentError if it is not a JWK Set, see EasySsf.parse_jwk_set.
    def initialize(keys)
      @keys = keys.is_a?(JwkSet) ? keys : EasySsf.parse_jwk_set(keys)
      freeze
    end

    # The keys.
    def jwk_set(refresh: false) # rubocop:disable Lint/UnusedMethodArgument -- the signature of the protocol
      @keys
    end

    def inspect
      "#<#{self.class.name} kids=#{@keys.kids.inspect}>"
    end
  end
end
