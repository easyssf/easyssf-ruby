# frozen_string_literal: true

require "json"

module EasySsf
  # The response to a push request (RFC 8935, section 2.2 to 2.4).
  #
  # +status+ is the HTTP status, +body+ the JSON error document (a Hash with +err+ and
  # +description+), +nil+ if the response has no body; send it with the PUSH_CONTENT_TYPE and
  # PUSH_CONTENT_LANGUAGE headers.
  PushResponse = Data.define(:status, :body) do
    # A response with an error document.
    def self.error(status, code, description)
      new(status: status, body: { "err" => code, "description" => description }.freeze)
    end

    def initialize(status:, body: nil)
      super
    end

    # Whether the SET was accepted.
    def accepted?
      status == 202
    end

    # The error document as JSON (a String), +nil+ if the response has no body.
    def body_bytes
      body.nil? ? nil : JSON.generate(body)
    end
  end
end
