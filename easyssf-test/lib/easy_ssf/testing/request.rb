# frozen_string_literal: true

require "faraday"
require "json"
require "uri"

module EasySsf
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
  end
end
