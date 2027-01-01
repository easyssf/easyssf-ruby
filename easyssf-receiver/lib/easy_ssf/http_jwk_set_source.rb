# frozen_string_literal: true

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
          # the JWK Set URL is one the transmitter provides and may hold a token: not named
          raise TransmitterUnavailableError.new("could not retrieve the keys to verify the SET", cause: e)
        end
        begin
          keys = EasySsf.parse_jwk_set(body)
        rescue ArgumentError
          # what the parser says quotes what it stumbled over: text of the transmitter
          raise TransmitterUnavailableError, "the JWK Set endpoint of the transmitter did not answer with a JWK Set"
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
              "could not retrieve the keys: the transmitter answered with status #{response.status}"
      end

      response.body
    end
  end
end
