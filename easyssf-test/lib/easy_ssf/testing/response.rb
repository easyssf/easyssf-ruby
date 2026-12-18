# frozen_string_literal: true

require "json"

module EasySsf
  module Testing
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
  end
end
