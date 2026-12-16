# frozen_string_literal: true

require "jwt"

require_relative "errors"
require_relative "transmitter"

# Where the keys that verify the SETs of a transmitter come from: the JwkSetSource protocol, a
# static JWK Set, and the HTTP source that fetches the transmitter's JWK Set, caches it and
# fetches it again when a SET names a key it does not know, rate limited. The port of
# +receiver/jwks.go+.
#
# A JWK Set is an EasySsf::JwkSet of EasySsf::Jwk, the +KeySet+ and +Key+ of joserfc in the Python
# port: each the JWK as it was published (a Hash with String keys) with the public key built from
# it (an OpenSSL::PKey, by the jwt gem).
module EasySsf
  # How long a fetched JWK Set is used before it is fetched again, by default, in seconds.
  DEFAULT_CACHE_LIFETIME = 300
  # How soon after a fetch the JWK Set may be fetched again for an unknown key, by default, in
  # seconds.
  DEFAULT_REFRESH_RATE_LIMIT = 30
  # How long the default fetch waits for the JWK Set endpoint, in seconds; the
  # DEFAULT_HTTP_TIMEOUT of the transmitter calls.
  DEFAULT_FETCH_TIMEOUT = 5
  # The +Accept+ header of a JWK Set request (RFC 7517, section 8.5.1).
  JWK_SET_ACCEPT = "application/jwk-set+json, application/json"

  # A public key of a transmitter: the JWK as it was published and the key to verify signatures
  # with. Immutable. Keys of the types RSA and EC (P-256, P-384, P-521) are supported; Ed25519
  # (+OKP+) is not in this port, the jwt gem needs an extension for it, and EasySsf.parse_jwk_set
  # skips such a key like one of an unknown type.
  class Jwk
    # The key types a Jwk can be built for.
    SUPPORTED_KEY_TYPES = %w[RSA EC].freeze
    # The curves of an EC key a Jwk can be built for (RFC 7518, section 6.2.1.1).
    SUPPORTED_CURVES = %w[P-256 P-384 P-521].freeze
    # The members of a JWK that make up the public key, by key type; the private ones are never
    # given to the jwt gem.
    PUBLIC_MEMBERS = { "RSA" => %w[n e].freeze, "EC" => %w[crv x y].freeze }.freeze
    private_constant :PUBLIC_MEMBERS

    # The members of the JWK as published (a frozen Hash with String keys), without the members of
    # a private key should the transmitter have published them.
    attr_reader :claims
    # The key to verify a signature with: an OpenSSL::PKey::RSA or OpenSSL::PKey::EC, public.
    attr_reader :verify_key

    # Whether a Jwk can be built for a JWK of this type (and curve): an RSA key, or an EC key on
    # one of the SUPPORTED_CURVES. +jwk+ is the JWK, a Hash with String keys.
    def self.supported?(jwk)
      return false unless jwk.is_a?(Hash)

      jwk["kty"] == "RSA" || (jwk["kty"] == "EC" && SUPPORTED_CURVES.include?(jwk["crv"]))
    end

    # +jwk+ is the JWK, a Hash with String keys (Symbol keys are accepted).
    #
    # Raises ArgumentError if it is not a JWK of a supported type (see Jwk.supported?), or the key
    # is malformed.
    def initialize(jwk)
      raise ArgumentError, "a JWK is a JSON object" unless jwk.is_a?(Hash)

      jwk = jwk.transform_keys(&:to_s)
      raise ArgumentError, "unsupported key type: #{jwk["kty"].inspect}" unless self.class.supported?(jwk)

      public_members = PUBLIC_MEMBERS.fetch(jwk["kty"])
      missing = public_members.reject { |name| jwk[name].is_a?(String) && !jwk[name].empty? }
      raise ArgumentError, "the #{jwk["kty"]} key lacks #{missing.join(", ")}" unless missing.empty?

      @verify_key = build_key(jwk.slice("kty", *public_members))
      private_members = %w[d p q dp dq qi oth k]
      @claims = Internal.deep_freeze(Internal.deep_copy(jwk.except(*private_members)))
      freeze
    end

    # The key id (+kid+), +nil+ if the key has none.
    def kid
      Claims.string_member(@claims, "kid")
    end

    # The key type (+kty+): +RSA+ or +EC+.
    def kty
      @claims["kty"]
    end

    # The algorithm the key is meant for (+alg+), +nil+ if the key does not say.
    def alg
      Claims.string_member(@claims, "alg")
    end

    # The use of the key (+use+): +sig+ or +enc+, +nil+ if the key does not say.
    def use
      Claims.string_member(@claims, "use")
    end

    # The curve of an EC key (+crv+), +nil+ for an RSA key.
    def crv
      Claims.string_member(@claims, "crv")
    end

    # The member of the JWK with the given name, +nil+ if absent.
    def [](name)
      @claims[name.to_s]
    end

    # The size of an RSA key in bits, 0 for other key types.
    def rsa_key_bits
      @verify_key.is_a?(OpenSSL::PKey::RSA) ? @verify_key.n.num_bits : 0
    end

    # Whether the other is a Jwk with the same members.
    def ==(other)
      other.is_a?(Jwk) && other.claims == @claims
    end
    alias eql? ==

    def hash
      @claims.hash
    end

    def inspect
      "#<#{self.class.name} kty=#{kty.inspect} kid=#{kid.inspect}>"
    end

    private

    def build_key(members)
      key = JWT::JWK.new(members).verify_key
      # an RSA key without modulus or exponent, a point that is not on the curve
      key.is_a?(OpenSSL::PKey::RSA) ? key.n.num_bits : key.check_key
      key
    rescue JWT::Error, OpenSSL::OpenSSLError, ArgumentError, TypeError, NoMethodError => e
      raise ArgumentError, "the #{members["kty"]} key is malformed: #{e.message}"
    end
  end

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

  # Supplies the JWK Set the SETs of a transmitter are verified against. A duck type: anything
  # that responds to +jwk_set+. It is used by several threads at once.
  module JwkSetSource
    # The current JwkSet. +refresh+ asks for a fetch because a SET names a key that is not in the
    # cached set; a source may rate limit that.
    #
    # Raises TransmitterUnavailableError if the keys could not be obtained right now.
    def jwk_set(refresh: false)
      raise NotImplementedError, "#{self.class} does not implement jwk_set(refresh: #{refresh})"
    end
  end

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

  # A JwkSetSource that fetches the JWK Set over HTTP and caches it. The location is resolved on
  # first use, so a transmitter that is not reachable does not prevent the receiver from starting.
  # The JWK Set is fetched again after +cache_lifetime+, and when a SET is signed with a key that
  # is not in it, at most once per +refresh_rate_limit+, so that bogus SETs cannot make the
  # receiver flood the transmitter. Concurrent callers wait for one fetch.
  #
  # A failed fetch is not cached: the next SET fetches again, and is reported as
  # TransmitterUnavailableError meanwhile.
  class HttpJwkSetSource
    include JwkSetSource

    # How long a fetched JWK Set is used before it is fetched again, in seconds.
    attr_reader :cache_lifetime
    # How soon after a fetch the JWK Set may be fetched again for an unknown key, in seconds.
    attr_reader :refresh_rate_limit

    # +client+ is the Faraday::Connection of the receiver. +url_or_resolver+ is the location of
    # the JWK Set (a String), or a resolver: anything that responds to +call+, takes no argument
    # and returns the location, called on first use, for example to read it from the transmitter
    # metadata; it raises a TransmitterUnavailableError when the location cannot be resolved right
    # now. The keywords:
    #
    # +cache_lifetime+:: how long a fetched JWK Set is used before it is fetched again.
    # +refresh_rate_limit+:: how soon after a fetch the JWK Set may be fetched again because a
    #                        SET names a key that is not in it.
    # +clock+:: the clock the cache ages by; the system clock by default.
    # +timeout+:: how long the default fetch waits for the response.
    # +max_response_size+:: the largest JWK Set the default fetch reads, in bytes;
    #                       MAX_RESPONSE_SIZE if +nil+.
    # +fetch+:: how the document at the resolved URL is fetched: anything that responds to +call+,
    #           takes the URL and returns the body of a successful response (a String), and raises
    #           for anything else (no response, a status that is not 2xx). A plain GET through
    #           EasySsf.send_request with the +timeout+ and the +max_response_size+ by default.
    #           The receiver passes a fetch that adds the Authorizer, the RetryOptions and the
    #           UriPolicy of the transmitter.
    def initialize(client, url_or_resolver, cache_lifetime: DEFAULT_CACHE_LIFETIME,
                   refresh_rate_limit: DEFAULT_REFRESH_RATE_LIMIT, clock: nil, timeout: DEFAULT_FETCH_TIMEOUT,
                   max_response_size: nil, fetch: nil)
      @client = client
      if url_or_resolver.respond_to?(:call)
        @fixed = nil
        @resolve = url_or_resolver
      else
        @fixed = url_or_resolver.to_s
        @resolve = nil
      end
      @cache_lifetime = cache_lifetime
      @refresh_rate_limit = refresh_rate_limit
      @clock = clock || SYSTEM_CLOCK
      @timeout = timeout
      @max_response_size = max_response_size
      @fetch = fetch || method(:get)
      @lock = Mutex.new # serializes the fetch and guards the cache
      @url = nil
      @keys = nil
      @fetched_at = nil
    end

    # The location of the JWK Set, +nil+ until it was resolved.
    attr_reader :url

    # The cached JwkSet, fetched when there is none, after the cache lifetime, or for +refresh+
    # once per rate limit.
    #
    # Raises TransmitterUnavailableError if the location could not be resolved, the JWK Set could
    # not be fetched or the endpoint did not answer with a JWK Set.
    def jwk_set(refresh: false)
      @lock.synchronize do
        next @keys unless needs_fetch?(@clock.call, refresh)

        @url ||= @fixed || @resolve.call
        url = @url
        begin
          body = @fetch.call(url)
        rescue TransmitterUnavailableError
          raise
        rescue StandardError => e
          raise TransmitterUnavailableError.new("could not retrieve the keys to verify the SET from #{url}", cause: e)
        end
        begin
          keys = EasySsf.parse_jwk_set(body)
        rescue ArgumentError => e
          raise TransmitterUnavailableError.new(
            "the JWK Set endpoint #{url} did not answer with a JWK Set", cause: e
          )
        end
        @fetched_at = @clock.call
        @keys = keys
      end
    end

    def inspect
      "#<#{self.class.name} url=#{(@url || @fixed).inspect} cached=#{!@keys.nil?}>"
    end

    private

    def needs_fetch?(now, refresh)
      return true if @keys.nil? || @fetched_at.nil?

      age = now - @fetched_at
      age >= @cache_lifetime || (refresh && age >= @refresh_rate_limit)
    end

    # The default fetch: a plain GET with the timeout and the bounded body, redirects only within
    # the origin (see UriPolicy).
    def get(url)
      response = EasySsf.send_request(
        @client, "GET", url,
        timeout: @timeout, max_response_size: @max_response_size, headers: { "Accept" => JWK_SET_ACCEPT }
      )
      unless response.successful?
        raise TransmitterUnavailableError,
              "could not retrieve the keys from #{url}: the transmitter answered with status #{response.status}"
      end

      response.body
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # Freezes a JSON value at any depth and returns it.
    def self.deep_freeze(value)
      case value
      when Hash then value.each { |name, member| [name, member].each { |part| deep_freeze(part) } }
      when Array then value.each { |element| deep_freeze(element) }
      end
      value.freeze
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
