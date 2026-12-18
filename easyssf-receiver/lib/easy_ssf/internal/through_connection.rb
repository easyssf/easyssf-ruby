# frozen_string_literal: true

require "faraday"

module EasySsf
  module Internal
    # A Faraday adapter that sends every request through the connection of the application, so
    # that a connection of the receiver's own adds to it without changing it: the +_ThroughClient+
    # transport of the Python port, the copy of the client with a wrapping transport of the Go
    # port. The application's default headers (where the request has none of that name),
    # middleware, options (proxy, TLS, timeouts the request does not set) and adapter apply;
    # redirects are not followed here, the receiver follows them by hand.
    class ThroughConnection < Faraday::Adapter
      def initialize(app = nil, connection = nil)
        super(app)
        @connection = connection
      end

      # Sends the request of the env through the connection and takes over its response.
      def call(env)
        super
        url = env.url
        response = @connection.run_request(env.method, url, env.body, env.request_headers) do |request|
          # the URL is sent as it was built: the query is neither decoded nor sorted again, and
          # default parameters of the application's connection are not added
          request.params.clear
          request.options = request.options.dup.update(env.request)
          request.options.params_encoder = RawQuery.new(url.query)
        end
        # with on_data the application's adapter streamed the body to the callback already
        save_response(env, response.status, env.stream_response? ? +"" : response.body, response.headers,
                      response.reason_phrase)
        @app.call(env)
      end
    end
  end
end
