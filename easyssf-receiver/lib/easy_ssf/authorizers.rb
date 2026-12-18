# frozen_string_literal: true

module EasySsf
  # An Authorizer that applies several in order; an +invalidate+ reaches every one that implements
  # TokenInvalidator.
  class Authorizers
    include Authorizer

    # The authorizers, in order; a frozen Array.
    attr_reader :authorizers

    # The authorizers of an Enumerable, in order.
    def self.of(authorizers)
      new(*authorizers)
    end

    # +authorizers+ are the authorizers, in the order they are applied; +nil+ entries are skipped,
    # a callable becomes an AuthorizerFunc.
    def initialize(*authorizers)
      @authorizers = authorizers.compact.map { |authorizer| EasySsf.as_authorizer(authorizer) }.freeze
      freeze
    end

    # Applies every authorizer in order.
    def authorize(request)
      @authorizers.each { |authorizer| authorizer.authorize(request) }
      nil
    end

    # Invalidates every authorizer that caches a token.
    def invalidate
      @authorizers.each { |authorizer| EasySsf.invalidate_token(authorizer) }
      nil
    end

    def inspect
      "Authorizers(#{@authorizers.map(&:inspect).join(", ")})"
    end
  end
end
