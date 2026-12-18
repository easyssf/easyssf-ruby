# frozen_string_literal: true

require "faraday"

module EasySsf
  module Testing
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
  end
end
