# frozen_string_literal: true

require "faraday"

module EasySsf
  module Transmitting
    # One RFC 8935 request: a SET pushed to the endpoint of its receiver, over a
    # Faraday::Connection. Redirects are not followed: the endpoint is the one its receiver
    # named and the policy allowed.
    class HttpSetPusher
      include SetPusher

      # The content type of a pushed SET (RFC 8935, section 2.1).
      SECEVENT_MEDIA_TYPE = "application/secevent+jwt"
      # The longest a +Retry-After+ is honoured for, in seconds.
      MAX_RETRY_AFTER = 3600

      # +client+ is the Faraday::Connection, which must not follow redirects; +timeout+ the most
      # a push takes, in seconds.
      def initialize(client, timeout: 10)
        @client = client
        @timeout = timeout
      end

      # Implements SetPusher.
      def push(endpoint_url, authorization_header, encoded_set, headers: nil)
        begin
          response = @client.post(endpoint_url) do |request|
            # what the request is, is not for a tracer to say: its headers come first, and the
            # Authorization header is the receiver's alone
            (headers || {}).each { |name, value| request.headers[name] = value unless name.casecmp?("authorization") }
            request.headers["Content-Type"] = SECEVENT_MEDIA_TYPE
            request.headers["Accept"] = "application/json"
            request.headers["Authorization"] = authorization_header unless Claims.blank?(authorization_header)
            request.options.timeout = @timeout
            request.body = encoded_set
          end
        rescue StandardError => e
          # Any exception of the HTTP client is a push that failed. It is named by its class:
          # its message may name the push endpoint with its query, and is kept with the entry
          # of the outbox
          return PushResult.new(outcome: PushOutcome::FAILED, error: Uris.type_name(e))
        end
        result_of(response)
      end

      private

      def result_of(response)
        status = response.status
        # RFC 8935, section 2.2 has 202; a receiver that answers 200 or 204 took the SET too
        return PushResult.new(outcome: PushOutcome::DELIVERED) if (200..299).cover?(status)

        # A receiver that refuses a SET says why in a description, which is text of the receiver
        # and may quote the push endpoint with its query: the error code is kept if it is one
        # that is known (RFC 8935, section 2.4), and nothing else
        code = error_code(response.body)
        answer = [status, code].compact.join(" ")
        if status == 400
          return PushResult.new(outcome: PushOutcome::REFUSED, error: "#{status} #{code || ErrorCode::INVALID_REQUEST}")
        end

        retry_after = [429, 503].include?(status) ? retry_after_of(response.headers["Retry-After"]) : nil
        return PushResult.new(outcome: PushOutcome::FAILED, error: answer) if retry_after.nil?

        PushResult.new(outcome: PushOutcome::RETRY_AFTER, error: answer, retry_after: retry_after)
      end

      # +Retry-After+ in seconds (RFC 9110, section 10.2.3), capped at an hour; a date is treated
      # like no header.
      def retry_after_of(value)
        value.to_s.strip.match?(/\A[0-9]+\z/) ? [value.to_i, MAX_RETRY_AFTER].min : nil
      end

      # The error code of the error document a receiver answered with, +nil+ unless it is one
      # that is known.
      def error_code(body)
        EasySsf.known_error_code(Claims.parse(body.to_s)["err"])
      rescue ArgumentError
        nil
      end
    end
  end
end
