# frozen_string_literal: true

require "time"
require "timeout"
require "faraday"

require_relative "errors"

# What a request to the transmitter needs to be accepted, and how a failed call is tried again:
# the Authorizer protocol with the built-in authorizers, the endpoint a request is for, and the
# RetryOptions with the retry loop; a port of +receiver/authorizer.go+ of the Go port.
module EasySsf
  # The key of the entry in the +context+ of a request (<tt>request.options.context</tt> of a
  # Faraday::Request) that names the endpoint the request is for; the request context of the Go
  # port, the +extensions+ of the Python port.
  ENDPOINT_EXTENSION = "easyssf.endpoint"

  # The endpoints of the transmitter a request can be for, for an Authorizer that treats
  # endpoints differently. An open set of String constants: a custom caller may name an endpoint
  # of its own.
  module Endpoint
    # The transmitter configuration metadata.
    METADATA = "metadata"
    # The JWK Set.
    JWKS = "jwks"
    # The token endpoint of the client credentials grant.
    TOKEN = "token"
    # The configuration endpoint of the stream management API.
    CONFIGURATION = "configuration"
    # The status endpoint.
    STATUS = "status"
    # The add subject endpoint.
    ADD_SUBJECT = "add_subject"
    # The remove subject endpoint.
    REMOVE_SUBJECT = "remove_subject"
    # The verification endpoint.
    VERIFICATION = "verification"
    # The poll endpoint of the stream.
    POLL = "poll"
  end

  # Adds what a request to the transmitter needs to be accepted: the bearer token of a
  # TokenProvider (BearerToken), fixed headers such as an API key (StaticHeaders), headers for
  # particular endpoints (EndpointHeaders), or anything else, chained with Authorizers. Every call
  # of the receiver to the transmitter goes through one: metadata, JWK Set, stream management and
  # poll requests. The endpoint a request is for is in the request, see EasySsf.endpoint_of.
  #
  # An authorizer that also implements TokenInvalidator is told when the transmitter rejected a
  # request with 401, and the request is sent once more.
  #
  # A duck type: anything that responds to +authorize+ is an authorizer, and so is anything that
  # responds to +call+ where the library takes one (see AuthorizerFunc and EasySsf.as_authorizer).
  # An authorizer is used by several threads at once.
  module Authorizer
    # Adds what the request, the Faraday::Request about to be sent, needs: usually headers
    # (<tt>request.headers["Authorization"] = ...</tt>). Raises a TransmitterUnavailableError if
    # that cannot be obtained.
    def authorize(request)
      raise NotImplementedError, "#{self.class} does not implement authorize(request)"
    end
  end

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

  # An Authorizer written as a function: anything that responds to +call+ and takes the
  # Faraday::Request to authorize, or a block.
  #
  #   AuthorizerFunc.new { |request| request.headers["X-Api-Key"] = key }
  class AuthorizerFunc
    include Authorizer

    # +func+ is the callable, taking the Faraday::Request to authorize; a block does as well.
    def initialize(func = nil, &block)
      func ||= block
      raise ArgumentError, "an AuthorizerFunc needs a callable or a block" unless func.respond_to?(:call)

      @func = func
      freeze
    end

    # Calls the function.
    def authorize(request)
      @func.call(request)
      nil
    end
  end

  # An Authorizer that changes nothing: for transmitters whose endpoints need no authentication.
  class NoAuthorization
    include Authorizer

    # Changes nothing.
    def authorize(_request)
      nil
    end
  end

  # An Authorizer that sends the access token of a TokenProvider as bearer token (RFC 6750); none
  # if the provider gives +nil+ or <tt>""</tt>. It passes an +invalidate+ on to the provider.
  #
  # BearerToken.of is the lenient factory the library uses for what it is given as +authorizer+,
  # the +BearerToken+ function of the Python port; +new+ always wraps a token provider.
  class BearerToken
    include Authorizer

    # An Authorizer for whatever authenticates the calls to the transmitter: a provider that is an
    # Authorizer itself (+FixedToken+, +ClientCredentialsTokenProvider+) is returned as it is,
    # +nil+ gives a NoAuthorization, a TokenProvider (anything that responds to +access_token+) a
    # BearerToken, and a callable an AuthorizerFunc.
    #
    # Raises ArgumentError for anything else.
    def self.of(provider)
      return NoAuthorization.new if provider.nil?
      return provider if provider.respond_to?(:authorize)
      return new(provider) if provider.respond_to?(:access_token)
      return AuthorizerFunc.new(provider) if provider.respond_to?(:call)

      raise ArgumentError, "#{provider.class} is neither an Authorizer nor a TokenProvider"
    end

    # +provider+ is the TokenProvider: anything that responds to +access_token+.
    def initialize(provider)
      unless provider.respond_to?(:access_token)
        raise ArgumentError, "#{provider.class} is not a TokenProvider, it does not respond to access_token"
      end

      @provider = provider
      freeze
    end

    # Sets the +Authorization+ header to the token of the provider, if it has one.
    def authorize(request)
      token = @provider.access_token
      request.headers["Authorization"] = "Bearer #{token}" unless token.nil? || token.to_s.empty?
      nil
    end

    # Tells the provider to forget its cached token, if it caches one.
    def invalidate
      EasySsf.invalidate_token(@provider)
      nil
    end

    def inspect
      "BearerToken(#{@provider.inspect})"
    end
  end

  # An Authorizer that sets fixed headers on every request, for example an API key the transmitter
  # wants besides, or instead of, a bearer token.
  class StaticHeaders
    include Authorizer

    # +headers+ are the headers by name.
    def initialize(headers)
      @headers = EasySsf::Internal.header_hash(headers)
      freeze
    end

    # The headers, a copy.
    def headers
      @headers.dup
    end

    # Sets the headers.
    def authorize(request)
      @headers.each { |name, value| request.headers[name] = value }
      nil
    end

    # The names of the headers only: a value may be a secret.
    def inspect
      "StaticHeaders(#{@headers.keys.sort.inspect})"
    end
  end

  # An Authorizer that sets headers on the requests to particular endpoints only, by Endpoint.
  class EndpointHeaders
    include Authorizer

    # +headers+ are the headers by name, by endpoint:
    # <tt>{ Endpoint::STATUS => { "X-Status" => "yes" } }</tt>.
    def initialize(headers)
      raise ArgumentError, "the headers by endpoint must be a Hash" unless headers.respond_to?(:to_h)

      @headers = headers.to_h { |endpoint, values| [endpoint.to_s.freeze, EasySsf::Internal.header_hash(values)] }
      @headers.freeze
      freeze
    end

    # Sets the headers of the endpoint the request is for.
    def authorize(request)
      @headers.fetch(EasySsf.endpoint_of(request), nil)&.each { |name, value| request.headers[name] = value }
      nil
    end

    # The endpoints only: a value may be a secret.
    def inspect
      "EndpointHeaders(#{@headers.keys.sort.inspect})"
    end
  end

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

  # The HTTP statuses a call is tried again on when RetryOptions#retryable_statuses names none:
  # request timeout, too many requests, and the 5xx of a transmitter in trouble.
  DEFAULT_RETRYABLE_STATUSES = [408, 429, 500, 502, 503, 504].freeze

  # How a call to the transmitter that fails for a reason that may pass is tried again: a
  # connection error or timeout, or a response with one of the +retryable_statuses+. The delay
  # starts at +initial_backoff+, doubles up to +max_backoff+, and follows a +Retry-After+ header
  # when the transmitter sends one. Management, metadata and JWK Set calls retry; poll requests do
  # not, the poller has its interval and honours +Retry-After+ itself. Start from
  # EasySsf.default_retry_options; the default values do not retry.
  #
  # The members, all keywords of +new+ (durations are seconds, Integer or Float):
  #
  # +max_retries+:: how many times a failed call is tried again; 0 never.
  # +initial_backoff+:: the delay before the first retry; a quarter of a second if zero.
  # +max_backoff+:: the longest delay between two tries, also for a +Retry-After+ header;
  #                 unbounded if zero.
  # +retryable_statuses+:: the HTTP statuses that are tried again; DEFAULT_RETRYABLE_STATUSES if
  #                        +nil+.
  RetryOptions = Data.define(:max_retries, :initial_backoff, :max_backoff, :retryable_statuses) do
    # The options of a +RetryConfig+ (anything with +max_retries+, +initial_backoff+ and
    # +max_backoff+), the +Options+ of the Go port.
    def self.from_config(config)
      new(max_retries: config.max_retries, initial_backoff: config.initial_backoff, max_backoff: config.max_backoff)
    end

    def initialize(max_retries: 0, initial_backoff: 0, max_backoff: 0, retryable_statuses: nil)
      retryable_statuses = retryable_statuses.to_a.dup.freeze unless retryable_statuses.nil?
      super
    end

    # Whether a response with the status is tried again.
    def retryable?(status)
      (retryable_statuses || DEFAULT_RETRYABLE_STATUSES).include?(status)
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # The delay before the first retry when RetryOptions#initial_backoff is zero, in seconds.
    FALLBACK_BACKOFF = 0.25

    # What EasySsf.retrying tries again. Python retries +httpx.TransportError+, which is every
    # failure to get a response: connection refused or reset, a failed TLS handshake
    # (+httpx.ConnectError+), and the connect, read, write and pool timeouts; and the builtin
    # +TimeoutError+ of the deadline around the call. In Faraday terms that is
    # Faraday::ConnectionFailed, Faraday::SSLError (a TLS failure is a +ConnectError+ in httpx, so
    # it is retried here as well; the retries are few and bounded) and Faraday::TimeoutError, plus
    # Timeout::Error for a deadline set with the +timeout+ library. A TransmitterUnavailableError
    # says the transmitter could not be called: the token for it could not be obtained, say.
    RETRIED_ERRORS = [
      Faraday::ConnectionFailed, Faraday::SSLError, Faraday::TimeoutError, Timeout::Error, TransmitterUnavailableError
    ].freeze

    # A copy of a Hash of headers with String names and values, frozen.
    def self.header_hash(headers)
      raise ArgumentError, "headers must be a Hash of names and values" unless headers.respond_to?(:to_h)

      headers.to_h { |name, value| [name.to_s.freeze, value.to_s.freeze] }.freeze
    end

    # An HTTP-date (RFC 9110, section 5.6.7) as a Time, +nil+ if the value is none.
    def self.http_date(value)
      Time.httpdate(value)
    rescue ArgumentError
      nil
    end

    # The value of a header whatever the case of its name in +headers+, a Faraday::Utils::Headers
    # (case-insensitive by itself) or a plain Hash; +nil+ if absent.
    def self.header(headers, name)
      return nil unless headers.respond_to?(:[])

      value = headers[name]
      if value.nil? && headers.respond_to?(:each_pair)
        headers.each_pair { |key, candidate| break value = candidate if key.to_s.casecmp?(name) }
      end
      value.is_a?(Array) ? value.first : value
    end
  end

  class << self
    # Marks the request, a Faraday::Request, with the endpoint it is for (see Endpoint) and
    # returns it. The marker is the ENDPOINT_EXTENSION entry of <tt>request.options.context</tt>;
    # the context Hash is replaced, not changed, as a request shares the one of its connection.
    def with_endpoint(request, endpoint)
      request.options ||= Faraday::RequestOptions.new # a request not built by a connection has none
      context = request.options.context
      context = context.is_a?(Hash) ? context.dup : {}
      context[ENDPOINT_EXTENSION] = endpoint
      request.options.context = context
      request
    end

    # The endpoint the request is for, +nil+ if unknown. +request+ is a Faraday::Request, or the
    # Faraday::Env an adapter or middleware sees it as.
    def endpoint_of(request)
      options = if request.respond_to?(:options) then request.options
                elsif request.respond_to?(:request) then request.request
                end
      context = options.context if options.is_a?(Faraday::RequestOptions)
      endpoint = context[ENDPOINT_EXTENSION] if context.is_a?(Hash)
      endpoint.is_a?(String) && !endpoint.empty? ? endpoint : nil
    end

    # The Authorizer in whatever is given as one: the object itself if it responds to +authorize+,
    # an AuthorizerFunc for a callable, a NoAuthorization for +nil+.
    #
    # Raises ArgumentError for anything else.
    def as_authorizer(authorizer)
      return NoAuthorization.new if authorizer.nil?
      return authorizer if authorizer.respond_to?(:authorize)
      return AuthorizerFunc.new(authorizer) if authorizer.respond_to?(:call)

      raise ArgumentError, "#{authorizer.class} is not an Authorizer: it responds to neither authorize nor call"
    end

    # Calls +invalidate+ if the authorizer (or token provider) is a TokenInvalidator, that is, if
    # it responds to +invalidate+; whether it was.
    def invalidate_token(authorizer) # rubocop:disable Naming/PredicateMethod -- the name of the other ports
      return false unless authorizer.respond_to?(:invalidate)

      authorizer.invalidate
      true
    end

    # The defaults: two retries, a quarter of a second doubling up to five seconds, on 408, 429,
    # 500, 502, 503 and 504.
    def default_retry_options
      RetryOptions.new(max_retries: 2, initial_backoff: 0.25, max_backoff: 5)
    end

    # Runs the call, the block or a callable without arguments that returns the response
    # (anything with +status+ and +headers+), and tries it again per the options: on a connection
    # error or timeout (Faraday::ConnectionFailed, Faraday::SSLError, Faraday::TimeoutError,
    # Timeout::Error), when the transmitter could not be called (TransmitterUnavailableError, the
    # token for it could not be obtained, say), or on a response with a retryable status. The last
    # response is returned, the last error raised. Any other error is raised as it is, trying
    # again would not help.
    #
    #   response = EasySsf.retrying(options) { EasySsf.send_request(client, :get, url) }
    #
    # +sleep+ waits between two tries: anything that responds to +call+ and takes the seconds,
    # <tt>Kernel#sleep</tt> by default. A component that can be stopped passes a wait that its
    # +stop+ interrupts, the counterpart of the cancellation of the Python port: when the sleeper
    # returns +false+ the retries end at once, with the last response returned or the last error
    # raised; an error it raises is raised as it is.
    def retrying(options, call = nil, sleep: Kernel.method(:sleep), &block)
      call ||= block
      raise ArgumentError, "retrying needs a block or a callable" unless call.respond_to?(:call)

      delay = options.initial_backoff.positive? ? options.initial_backoff : Internal::FALLBACK_BACKOFF
      attempt = 0
      loop do
        response = nil
        error = nil
        begin
          response = call.call
        rescue *Internal::RETRIED_ERRORS => e
          error = e
        end
        return response if error.nil? && !options.retryable?(response.status)

        if attempt < options.max_retries
          wait = (retry_after(response) unless response.nil?) || delay
          wait = [wait, options.max_backoff].min if options.max_backoff.positive?
          interrupted = sleep.call(wait) == false
        end
        if attempt >= options.max_retries || interrupted
          raise error unless error.nil?

          return response
        end
        delay *= 2
        delay = [delay, options.max_backoff].min if options.max_backoff.positive?
        attempt += 1
      end
    end

    # The +Retry-After+ header of the response as a delay in seconds (RFC 9110, section 10.2.3):
    # a number of seconds, or an HTTP-date measured from +now+ (a Time, the system clock if +nil+)
    # and zero when it has passed. +nil+ if the response has no header, or one that is neither.
    def retry_after(response, now: nil)
      value = Internal.header(response.headers, "Retry-After").to_s.strip
      return nil if value.empty?
      return value.to_i if value.match?(/\A[0-9]+\z/)

      date = Internal.http_date(value)
      date.nil? ? nil : [date - (now || Time.now), 0].max
    end
  end
end
