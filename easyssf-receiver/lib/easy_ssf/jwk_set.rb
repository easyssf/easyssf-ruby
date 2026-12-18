# frozen_string_literal: true

module EasySsf
  # A JWK Set (RFC 7517, section 5): the keys of a transmitter. Immutable and Enumerable over its
  # Jwk; EasySsf.parse_jwk_set reads one from its JSON.
  class JwkSet
    include Enumerable

    # The keys (a frozen Array of Jwk), in the order of the document.
    attr_reader :keys

    # +keys+ are the keys: Jwk, or JWKs (Hashes) to build them from.
    #
    # Raises ArgumentError for a JWK no Jwk can be built from.
    def initialize(keys = [])
      @keys = keys.map { |key| key.is_a?(Jwk) ? key : Jwk.new(key) }.freeze
      freeze
    end

    # Calls the block with every key; an Enumerator without a block.
    def each(&)
      @keys.each(&)
    end

    # The number of keys.
    def size
      @keys.size
    end
    alias length size

    # Whether the set has no key.
    def empty?
      @keys.empty?
    end

    # The key ids of the keys, in order; +nil+ for a key without one.
    def kids
      @keys.map(&:kid)
    end

    # The first key with the key id, +nil+ if there is none.
    def [](kid)
      @keys.find { |key| key.kid == kid }
    end

    # The set as the JSON object it is published as: <tt>{ "keys" => [...] }</tt>.
    def to_h
      { "keys" => @keys.map(&:claims) }
    end

    # Whether the other is a JwkSet with the same keys in the same order.
    def ==(other)
      other.is_a?(JwkSet) && other.keys == @keys
    end
    alias eql? ==

    def hash
      @keys.hash
    end

    def inspect
      "#<#{self.class.name} kids=#{kids.inspect}>"
    end
  end

  # Reads a JwkSet (RFC 7517, section 5) from its JSON (a String) or its decoded object (a Hash
  # with String keys). A key whose +kty+ is not understood is skipped, as RFC 7517 allows, and so
  # is a key of a type or on a curve this port does not support (+OKP+, that is Ed25519, +oct+,
  # +secp256k1+: they could not verify a SET here anyway); an empty set is a set, so that a
  # transmitter that rotated all its keys away is reported as an unknown key, not as unavailable.
  #
  # Raises ArgumentError if the document is not a JWK Set, or an RSA or EC key is malformed.
  def self.parse_jwk_set(document)
    return document if document.is_a?(JwkSet)

    begin
      claims = document.is_a?(Hash) ? document.transform_keys(&:to_s) : Claims.parse(document)
    rescue ArgumentError => e
      raise ArgumentError, "not a JWK Set: #{e.message}"
    end
    entries = claims["keys"]
    raise ArgumentError, "not a JWK Set: no keys array" unless entries.is_a?(Array)

    keys = entries.filter_map do |entry|
      raise ArgumentError, "not a JWK Set: a key is not a JSON object" unless entry.is_a?(Hash)

      entry = entry.transform_keys(&:to_s)
      raise ArgumentError, "not a JWK Set: a key is malformed: it has no kty" unless entry["kty"].is_a?(String)
      next unless Jwk.supported?(entry)

      begin
        Jwk.new(entry)
      rescue ArgumentError => e
        raise ArgumentError, "not a JWK Set: a key is malformed: #{e.message}"
      end
    end
    JwkSet.new(keys)
  end
end
