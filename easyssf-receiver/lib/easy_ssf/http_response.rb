# frozen_string_literal: true

require "uri"
require "faraday"

module EasySsf
  # How long a call to the transmitter waits for its response when nothing else is configured, in
  # seconds: 5, as in the Java library. A long poll waits for its hold time plus LONG_POLL_MARGIN
  # instead.
  DEFAULT_HTTP_TIMEOUT = 5

  # How much longer than the hold time of the transmitter a long poll waits for the response, in
  # seconds, so that the transmitter answers before the receiver gives up (RFC 8936, section 2.5).
  LONG_POLL_MARGIN = 10

  # How large a response body may be when nothing else is configured
  # (<tt>easyssf.receiver.http.max-response-size</tt>): 4 MiB, as in the Java library. Metadata,
  # JWK Sets, stream configurations and poll responses stay far below it, and an endpoint must not
  # be able to exhaust the receiver's memory.
  MAX_RESPONSE_SIZE = 4 << 20

  # How many redirects of one call are followed at most.
  MAX_REDIRECTS = 10

  # What a call to the transmitter answered with, whatever the status: the +status+ (an Integer),
  # the +headers+ (a Faraday::Utils::Headers, names are case-insensitive) and the +body+ (a
  # String of the bytes received, at most as large as the call allowed, MAX_RESPONSE_SIZE bytes
  # by default).
  #
  # +sent+ are the headers of the request as it was authorized and sent (a Hash), +nil+ for a
  # response that was not made by EasySsf.send_request. It is no member: it does not count for
  # equality and never shows in +inspect+, as the headers carry the access token.
  HttpResponse = Data.define(:status, :headers, :body) do
    # The headers of the request as it was authorized and sent, +nil+ if not known.
    attr_reader :sent

    def initialize(status:, headers: nil, body: nil, sent: nil)
      headers = Faraday::Utils::Headers.new.update(headers || {}) unless headers.is_a?(Faraday::Utils::Headers)
      @sent = sent
      super(status: status, headers: headers, body: body || "")
    end

    # Whether the status is a 2xx.
    def successful?
      status.between?(200, 299)
    end

    # The body as text (UTF-8), undecodable bytes replaced.
    def text
      body.dup.force_encoding(Encoding::UTF_8).scrub("�")
    end

    # The header with the given name (case-insensitive), +nil+ if absent.
    def header(name)
      Internal.header(headers, name)
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    JSON_TYPE = "application/json"

    # The statuses that redirect when the response has a +Location+, as httpx has them.
    REDIRECT_STATUSES = [301, 302, 303, 307, 308].freeze

    # The monotonic clock, in seconds.
    def self.monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # The value parsed as a URI, +nil+ if it is none.
    def self.uri_or_nil(value)
      URI.parse(value.to_s)
    rescue URI::InvalidURIError
      nil
    end

    # Performs one request without following a redirect. Returns the Faraday::Response, the body
    # (what the adapter streamed, or the body of the response if it does not stream) and the
    # headers the request was sent with.
    #
    # The URL is sent as it is given: the query is neither decoded nor sorted by Faraday's
    # parameter encoder, and default parameters of the connection are not added.
    #
    # +context+ (a Hash, or +nil+) is added to <tt>request.options.context</tt>, see
    # EasySsf.send_request.
    def self.perform(client, method, target, headers, body, authorizer, endpoint, limit, deadline, context = nil)
      streamed = nil
      sent = nil
      on_data = proc do |chunk, _received, env|
        raise Faraday::TimeoutError, "the response of #{target} did not arrive in time" if monotonic > deadline

        streamed ||= +"".b
        # the body of a redirect is not wanted: dropped instead of kept or counted
        next if REDIRECT_STATUSES.include?(env&.status)

        streamed << chunk.b
        raise ResponseTooLargeError.new(target, limit) if streamed.bytesize > limit
      end
      # Faraday takes a URL without scheme in lower case for a relative one
      url = target.sub(/\A[A-Za-z][A-Za-z0-9+.-]*:/, &:downcase)
      response = client.run_request(method.downcase.to_sym, url, body, headers) do |request|
        request.params.clear
        request.options.params_encoder = RawQuery.new(url[/\?([^#]*)/, 1])
        EasySsf.with_endpoint(request, endpoint)
        # the marker of the endpoint wins over an entry of the same name
        request.options.context = context.merge(request.options.context) unless context.nil? || context.empty?
        authorizer&.authorize(request)
        sent = request.headers.to_h
        remaining = deadline - monotonic
        raise Faraday::TimeoutError, "the call to #{target} did not finish in time" unless remaining.positive?

        options = request.options
        options.timeout = remaining
        %i[open_timeout read_timeout write_timeout].each do |name|
          options[name] = [options[name], remaining].min unless options[name].nil?
        end
        options.on_data = on_data
      end
      [response, streamed || response.body.to_s, sent]
    end

    # Whether the authorizer now sends other headers than the ones a request was sent with:
    # whether trying the request again asks the transmitter another question.
    def self.authorizes_differently?(client, authorizer, method, url, headers, body, endpoint, sent)
      return true if sent.nil?

      probe = client.build_request(method.to_s.downcase.to_sym) do |request|
        request.headers.update(headers)
        request.body = body
        EasySsf.with_endpoint(request, endpoint)
      end
      probe.path = url.to_s
      authorizer.authorize(probe)
      probe.headers.to_h != sent
    end

    # The +Location+ of a response that redirects, +nil+ if it does not.
    def self.redirect_location(response)
      REDIRECT_STATUSES.include?(response.status) ? header(response.headers, "Location") : nil
    end

    # The URL a +Location+ names, resolved against the URL of the request that was redirected,
    # whose fragment it keeps if it has none (RFC 9110, section 10.2.2).
    def self.resolve_location(current, location)
      resolved = URI.join(current, location.to_s)
      resolved.fragment ||= URI.parse(current).fragment
      resolved.to_s
    rescue URI::Error
      raise UriPolicyError, "the SSF transmitter redirected #{current} to #{location.inspect}, which is not a URL"
    end

    # The method of the request that follows a redirect, as httpx (and every browser) decides it:
    # a 303 and a 302 become a GET unless the request was a HEAD, a 301 turns a POST into a GET,
    # a 307 and a 308 keep the method.
    def self.redirect_method(method, status)
      return "GET" if [302, 303].include?(status) && method != "HEAD"
      return "GET" if status == 301 && method == "POST"

      method
    end

    # The body of a response that is not a redirect, if it is at most +limit+ bytes.
    def self.bounded_body(response, data, limit, url)
      declared = header(response.headers, "Content-Length").to_s.strip
      raise ResponseTooLargeError.new(url, limit) if declared.match?(/\A[0-9]+\z/) && declared.to_i > limit
      raise ResponseTooLargeError.new(url, limit) if data.bytesize > limit

      data
    end
  end

  class << self
    # Parses an absolute URL with a host and returns the URI.
    #
    # Raises UriPolicyError if the value is not one.
    def parse_absolute(value, description)
      uri = URI.parse(value.to_s)
      return uri unless uri.scheme.nil? || Claims.blank?(uri.host)

      raise UriPolicyError, "#{description} must be an absolute URI with a host"
    rescue URI::InvalidURIError
      # what the parser says ends with the text as it is: not quoted
      raise UriPolicyError, "#{description} is not a valid URI"
    end

    # Performs one request and returns the HttpResponse whatever its status; the +send+ of the
    # Python port. +client+ is the Faraday::Connection, +method+ the HTTP method (<tt>"GET"</tt>
    # or <tt>:get</tt>). The request is authorized by +authorizer+ if given, marked as being for
    # +endpoint+ (see Endpoint), sent with the +headers+ and the +body+ (a String), and its
    # response body may be at most +max_response_size+ bytes (MAX_RESPONSE_SIZE if +nil+). A
    # redirect is followed by hand, only within the origin and only where the +policy+ allows
    # (the strict UriPolicy if +nil+), see UriPolicy#check_redirect; the method and the body
    # change as httpx changes them: a GET without body after a 303 or 302, and after a 301 of a
    # POST.
    #
    # +timeout+ (seconds, DEFAULT_HTTP_TIMEOUT if +nil+) is how long the call may take as a whole:
    # the authorizer, the request and every redirect that is followed. It is the timeout of each
    # request (<tt>request.options.timeout</tt>), shrunk by the time already spent; where the
    # adapter streams the response, the deadline is checked with every chunk as well. A thread is
    # not interrupted: an authorizer or an adapter that blocks for longer is only noticed when it
    # returns. A call that runs out of time raises Faraday::TimeoutError, whether the adapter or
    # the deadline noticed (Python has +httpx.TimeoutException+ for the one and +TimeoutError+ for
    # the other).
    #
    # +context+ (a Hash, +nil+ for none) is added to <tt>request.options.context</tt>, where the
    # adapter and the middleware of the connection see it, as the +extensions+ of a request in
    # the Python port. The Poller passes <tt>{ cancelled: -> { ... } }</tt>, a probe that tells
    # whether the caller gave the request up. The adapters of Faraday do not look at it: a
    # request on a real socket ends with its response or its timeout. The in-process adapter of
    # +easyssf-test+ asks it while it holds a long poll.
    #
    # Raises Faraday::ConnectionFailed, Faraday::SSLError or Faraday::TimeoutError if no response
    # was received (in time), ResponseTooLargeError if the response body is larger than
    # +max_response_size+, TransmitterUnavailableError if the authorizer could not authorize the
    # request, and UriPolicyError if the transmitter redirected to where the policy does not
    # follow.
    def send_request(client, method, url, authorizer: nil, policy: nil, timeout: nil, max_response_size: nil,
                     headers: nil, body: nil, endpoint: nil, context: nil)
      policy ||= UriPolicy.new
      wait = timeout.nil? || !timeout.positive? ? DEFAULT_HTTP_TIMEOUT : timeout
      limit = max_response_size.nil? || !max_response_size.positive? ? MAX_RESPONSE_SIZE : max_response_size
      deadline = Internal.monotonic + wait
      method = method.to_s.upcase
      target = url.to_s
      followed = 0
      loop do
        response, data, sent = Internal.perform(client, method, target, headers, body, authorizer, endpoint, limit,
                                                deadline, context)
        location = Internal.redirect_location(response)
        if location.nil?
          return HttpResponse.new(status: response.status, headers: response.headers,
                                  body: Internal.bounded_body(response, data, limit, target), sent: sent)
        end

        redirected = Internal.resolve_location(target, location)
        policy.check_redirect(redirected, url.to_s, followed: followed)
        followed += 1
        target = redirected
        next_method = Internal.redirect_method(method, response.status)
        if next_method != method
          method = next_method
          body = nil
        end
      end
    end

    # Performs a GET, tried again per +retry_options+ (a RetryOptions, not at all if +nil+), and
    # returns the body of a 2xx response (a String). +accept+ is the +Accept+ header, +sleep+
    # waits between two tries (see EasySsf.retrying); the other arguments are the ones of
    # send_request.
    #
    # Raises TransmitterUnavailableError if the transmitter answered with another status, or the
    # request could not be authorized; Faraday::ConnectionFailed, Faraday::SSLError,
    # Faraday::TimeoutError, ResponseTooLargeError and UriPolicyError as send_request.
    def get_json(client, url, authorizer: nil, policy: nil, retry_options: nil, timeout: nil,
                 max_response_size: nil, accept: Internal::JSON_TYPE, endpoint: nil, sleep: Kernel.method(:sleep))
      response = retrying(retry_options || RetryOptions.new, sleep: sleep) do
        send_request(client, "GET", url, authorizer: authorizer, policy: policy, timeout: timeout,
                                         max_response_size: max_response_size, headers: { "Accept" => accept },
                                         endpoint: endpoint)
      end
      unless response.successful?
        raise TransmitterUnavailableError, "the transmitter answered with status #{response.status}"
      end

      response.body
    end

    # Calls an endpoint of the transmitter, authorized by +authorizer+, with a JSON body if given
    # (+json_body+, the encoded JSON), tried again per +retry_options+ (a RetryOptions, not at all
    # if +nil+), and once more when the transmitter answers 401 and the authorizer, told to
    # invalidate its token (TokenInvalidator), authorizes the request differently: the access
    # token expired or was revoked and there is a new one. An authorizer that has no other token,
    # a configured one for example, is not asked the same question twice. The HttpResponse comes
    # back whatever its status. +sleep+ waits between two tries
    # (see EasySsf.retrying): a component that can be stopped passes a wait its +stop+ interrupts.
    # The other arguments are the ones of send_request, +context+ among them.
    #
    # Raises TransmitterUnavailableError if the request could not be authorized;
    # Faraday::ConnectionFailed, Faraday::SSLError, Faraday::TimeoutError, ResponseTooLargeError
    # and UriPolicyError as send_request.
    def exchange(client, method, url, authorizer: nil, policy: nil, retry_options: nil, timeout: nil,
                 max_response_size: nil, json_body: nil, endpoint: nil, sleep: Kernel.method(:sleep), context: nil)
      options = retry_options || RetryOptions.new
      headers = { "Accept" => Internal::JSON_TYPE }
      headers["Content-Type"] = Internal::JSON_TYPE unless json_body.nil?
      call = lambda do
        send_request(client, method, url, authorizer: authorizer, policy: policy, timeout: timeout,
                                          max_response_size: max_response_size, headers: headers, body: json_body,
                                          endpoint: endpoint, context: context)
      end
      response = retrying(options, call, sleep: sleep)
      if response.status == 401 && !authorizer.nil? && invalidate_token(authorizer) &&
         Internal.authorizes_differently?(client, authorizer, method, url, headers, json_body, endpoint, response.sent)
        return retrying(options, call, sleep: sleep)
      end

      response
    end
  end
end
