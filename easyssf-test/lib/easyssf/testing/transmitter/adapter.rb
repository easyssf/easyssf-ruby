# frozen_string_literal: true

require "faraday"
require "json"
require "uri"

module EasySsf
  # Test support for code that receives SETs, see <tt>easyssf/testing.rb</tt>; here the in-process
  # HTTP client of the TestTransmitter.
  module Testing
    # An HTTP request as the in-process adapter hands it to a TestTransmitter or to the
    # interceptor of a client: the counterpart of the +httpx.Request+ of the Python port.
    #
    # +http_method+ is the HTTP method in upper case (<tt>"GET"</tt>), +url+ a URI, +headers+ a
    # <tt>Faraday::Utils::Headers</tt> (names are case-insensitive), +body+ a String (empty if the
    # request has none), +timeout+ the read timeout of the request in seconds (+nil+ for none) and
    # +context+ the <tt>request.options.context</tt> of the Faraday request (an empty Hash if none).
    Request = Data.define(:http_method, :url, :headers, :body, :timeout, :context) do
      def initialize(http_method:, url:, headers: nil, body: nil, timeout: nil, context: nil)
        url = URI.parse(url) if url.is_a?(String)
        headers = Faraday::Utils::Headers.new.update(headers || {}) unless headers.is_a?(Faraday::Utils::Headers)
        super(http_method: http_method.to_s.upcase, url: url, headers: headers, body: body || "",
              timeout: timeout, context: context || {})
      end

      # The path of the URL.
      def path
        url.path
      end

      # The scheme, host and port of the URL, the port left out if it is the default of the scheme:
      # <tt>https://transmitter.example</tt>.
      def origin
        port = url.port.nil? || url.port == url.default_port ? "" : ":#{url.port}"
        "#{url.scheme}://#{url.host}#{port}"
      end

      # The query parameters, the first value of each name.
      def params
        URI.decode_www_form(url.query || "").reverse.to_h
      rescue ArgumentError
        {}
      end

      # The header with the given name (case-insensitive), +nil+ if absent.
      def header(name)
        headers[name]
      end

      # The body as decoded JSON.
      #
      # Raises <tt>JSON::ParserError</tt> if it is not JSON.
      def json
        JSON.parse(body)
      end

      # Whether the caller gave the request up: <tt>request.options.context[:cancelled]</tt>, if
      # it is there, is something that responds to +call+ and returns +true+ once the caller no
      # longer waits for the response (the receiver was stopped). The transmitter asks while it
      # holds a long poll; a real connection would be closed instead.
      def cancelled?
        cancelled = context[:cancelled] || context["cancelled"] if context.is_a?(Hash)
        cancelled.respond_to?(:call) ? cancelled.call == true : false
      end

      def inspect
        "#<#{self.class.name} #{http_method} #{url}>"
      end
    end

    # An HTTP response of a TestTransmitter or of the interceptor of a client: the +status+, the
    # +headers+ (a Hash) and the +body+, a String or, for a response that is streamed in chunks
    # without a +Content-Length+, anything that responds to +each+ and yields Strings.
    Response = Data.define(:status, :headers, :body) do
      # A response with the value as JSON body and <tt>Content-Type: application/json</tt>.
      def self.json(status, value, headers = nil)
        new(status, { "Content-Type" => "application/json" }.merge(headers || {}), JSON.generate(value))
      end

      # What a handler may return as a response: a Response, a status (an Integer) or an Array of
      # status, headers and body.
      #
      # Raises ArgumentError for anything else.
      def self.of(value)
        case value
        when Response then value
        when Integer then new(value)
        when Array then new(*value)
        else raise ArgumentError, "expected a Response, a status or [status, headers, body], got #{value.inspect}"
        end
      end

      def initialize(status:, headers: nil, body: nil)
        super(status: Integer(status), headers: headers || {}, body: body || "")
      end
    end

    # A Faraday adapter that answers requests for the hosts of the given transmitters in-process,
    # each from its handler (TestTransmitter#handle), and refuses every other host with a
    # <tt>Faraday::ConnectionFailed</tt>, so a test never reaches the network. The counterpart of
    # the +InProcessTransport+ of the Python port.
    #
    #   client = Faraday.new { |faraday| faraday.adapter EasySsf::Testing::InProcessAdapter, first, second }
    #
    # EasySsf::Testing.client_for builds such a connection, TestTransmitter#client is one for a
    # single transmitter.
    #
    # It behaves as a real adapter where a receiver relies on it:
    #
    # * the response has the status, the headers (<tt>Faraday::Utils::Headers</tt>,
    #   case-insensitive) and the body as a String; a String body gets a +Content-Length+ unless
    #   the handler set one, a body in chunks has none;
    # * redirects are not followed: a 3xx comes back as it is;
    # * a long poll the transmitter holds for longer than the read timeout of the request
    #   (<tt>request.options.read_timeout</tt> or <tt>timeout</tt>) ends in a
    #   <tt>Faraday::TimeoutError</tt> after that time;
    # * with <tt>request.options.on_data</tt> the body is given to the callback in chunks of at
    #   most 64 KiB, after status and headers are set on the env, and the body of the response is
    #   empty; what the callback raises ends the request;
    # * what the handler or the interceptor raises reaches the caller as it is, so that an
    #   interceptor can raise <tt>Faraday::ConnectionFailed</tt> or <tt>Faraday::TimeoutError</tt>.
    #
    # The +interceptor+ (a block, or anything that responds to +call+) sees every Request before it
    # is routed: what it returns is the response (a Response, a status or
    # <tt>[status, headers, body]</tt>), +nil+ lets the request through to the transmitter of its
    # host. It is what wrapping the transport is in the Python tests (a redirecting, a flaky, a
    # rate limiting transport) and, without transmitters, what +httpx.MockTransport+ is. It is
    # called on the thread that makes the request, possibly on several at once.
    class InProcessAdapter < Faraday::Adapter
      CHUNK_SIZE = 64 << 10
      private_constant :CHUNK_SIZE

      # The transmitters the adapter routes to, a frozen Array.
      attr_reader :transmitters

      def initialize(app = nil, *transmitters, interceptor: nil, &block)
        super(app)
        @transmitters = transmitters.flatten.freeze
        @interceptor = interceptor || block
      end

      # Answers the request of the env from the interceptor or the transmitter of its host,
      # without a socket.
      def call(env)
        super
        request = request_of(env)
        deliver(env, Response.of(@interceptor&.call(request) || route(request).handle(request)))
        @app.call(env)
      end

      private

      def request_of(env)
        body = env.body
        body = body.read if body.respond_to?(:read)
        Request.new(
          http_method: env.method, url: env.url, headers: env.request_headers, body: body.to_s,
          timeout: request_timeout(:read, env.request), context: env.request.context
        )
      end

      def route(request)
        origin = request.origin
        @transmitters.each do |transmitter|
          return transmitter if transmitter.issuer.start_with?("#{origin}/")
        end
        raise Faraday::ConnectionFailed,
              "no route to #{origin}, the test transmitters are #{@transmitters.map(&:issuer).inspect}"
      end

      def deliver(env, response)
        chunked = !response.body.is_a?(String)
        chunks = chunked ? response.body.enum_for(:each) : chunks_of(response.body)
        streamed = env.stream_response?
        save_response(env, response.status, streamed ? +"" : chunks.to_a.join, response.headers,
                      finished: !streamed) do |headers|
          headers["Content-Length"] ||= response.body.bytesize.to_s unless chunked
        end
        return unless streamed

        env.stream_response { |&on_data| chunks.each { |chunk| on_data.call(chunk) } }
        env.response.finish(env)
      end

      def chunks_of(body)
        Enumerator.new do |chunks|
          offset = 0
          while offset < body.bytesize
            chunks << body.byteslice(offset, CHUNK_SIZE)
            offset += CHUNK_SIZE
          end
        end
      end
    end

    # A <tt>Faraday::Connection</tt> that answers requests for the hosts of the given transmitters
    # in-process, each from its handler, and refuses every other host with a
    # <tt>Faraday::ConnectionFailed</tt>, so a test never reaches the network. It has no
    # middleware: bodies are Strings. TestTransmitter#client is one for a single transmitter; a
    # receiver with several transmitters gets one for all of them.
    #
    # The block, if given, is the interceptor of the InProcessAdapter: it sees every Request
    # first, answers it with what it returns and lets it through to the transmitter with +nil+.
    #
    #   flaky = EasySsf::Testing.client_for(transmitter) do |request|
    #     raise Faraday::ConnectionFailed, "connection refused" if (attempts += 1) == 1
    #     EasySsf::Testing::Response.new(302, { "Location" => to }) if request.path.start_with?("/redirect/")
    #   end
    #   mock = EasySsf::Testing.client_for { |request| EasySsf::Testing::Response.json(200, { "keys" => [] }) }
    def self.client_for(*transmitters, &interceptor)
      Faraday.new { |faraday| faraday.adapter InProcessAdapter, *transmitters.flatten, interceptor: interceptor }
    end
  end
end
