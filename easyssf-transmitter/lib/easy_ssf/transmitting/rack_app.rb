# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # The endpoints as a Rack application, to run with any Rack server or to mount in an
    # application of a framework; what Transmitting.rack_app returns. A request that is for no
    # transmitter is answered with 404. Rack is spoken, not required: the response is
    # <tt>[status, headers, body]</tt> with lowercase header names.
    class RackApp
      # +endpoints+ is the Endpoints object to serve.
      def initialize(endpoints)
        @endpoints = endpoints
        freeze
      end

      # Answers a Rack request.
      def call(env)
        response = @endpoints.handle(
          EndpointRequest.new(http_method: env["REQUEST_METHOD"], url: url_of(env), headers: headers_of(env),
                              body: body_of(env))
        )
        headers = response.headers.transform_keys(&:downcase)
        body = env["REQUEST_METHOD"] == "HEAD" ? "" : response.body
        headers["content-length"] = response.body.bytesize.to_s unless [204, 304].include?(response.status)
        [response.status, headers, [body]]
      end

      private

      def url_of(env)
        host = env["HTTP_HOST"] || "#{env["SERVER_NAME"]}:#{env["SERVER_PORT"]}"
        url = "#{env["rack.url_scheme"] || "http"}://#{host}#{env["SCRIPT_NAME"]}#{env["PATH_INFO"]}"
        Claims.blank?(env["QUERY_STRING"]) ? url : "#{url}?#{env["QUERY_STRING"]}"
      end

      def headers_of(env)
        headers = env.select { |name, _| name.start_with?("HTTP_") }
                     .to_h { |name, value| [name.delete_prefix("HTTP_").tr("_", "-").downcase, value] }
        headers["content-type"] = env["CONTENT_TYPE"] unless env["CONTENT_TYPE"].nil?
        headers
      end

      # One byte more than the limit is enough to know that the request is too large.
      def body_of(env)
        env["rack.input"]&.read(Endpoints::MAX_REQUEST_SIZE + 1).to_s
      end
    end

    # The endpoints as a Rack application, see RackApp.
    def self.rack_app(endpoints)
      RackApp.new(endpoints)
    end
  end
end
