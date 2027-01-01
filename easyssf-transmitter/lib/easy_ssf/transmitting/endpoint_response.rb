# frozen_string_literal: true

require "json"

module EasySsf
  module Transmitting
    # The answer to a request: +status+, +headers+ by their names as they are sent, and +body+,
    # a String.
    EndpointResponse = Data.define(:status, :headers, :body) do
      # A response with a JSON body.
      def self.json(status, body)
        new(status: status, headers: { "Content-Type" => "application/json", "Cache-Control" => "no-store" },
            body: JSON.generate(body))
      end

      # A response that says what is wrong.
      def self.error(status, code, description)
        json(status, { "err" => code, "description" => description })
      end

      def initialize(status:, headers: {}, body: "")
        super(status: status, headers: headers.dup.freeze, body: body)
      end

      # The response with further headers.
      def with_headers(more)
        with(headers: headers.merge(more))
      end
    end
  end
end
