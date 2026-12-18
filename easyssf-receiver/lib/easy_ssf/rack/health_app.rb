# frozen_string_literal: true

require "json"

module EasySsf
  module Rack
    # The health of a Receiver as a Rack application: +GET+ (or +HEAD+) answers Receiver#health
    # as JSON (ReceiverHealth#to_mapping), 200 while the receiver is healthy or degraded (no
    # contact with a transmitter yet, the application starts without it), 503 when it is
    # unhealthy (a poll failed, a stream cannot be used); any other method is answered with 405.
    # No transmitter is called. The counterpart of +health_router+ of the Python port; the path
    # is where the application mounts it.
    #
    #   map("/health") { run EasySsf::Rack::HealthApp.new(receiver) }                 # config.ru
    #   mount EasySsf::Rack::HealthApp.new(receiver), at: "/health"                   # Rails routes
    #
    # Safe for concurrent use.
    class HealthApp
      HTTP_OK = 200
      METHOD_NOT_ALLOWED = 405
      HTTP_UNAVAILABLE = 503
      private_constant :HTTP_OK, :METHOD_NOT_ALLOWED, :HTTP_UNAVAILABLE

      # The receiver whose health is served.
      attr_reader :receiver

      # +receiver+ is the Receiver, or anything that responds to +health+ and returns a
      # ReceiverHealth.
      def initialize(receiver)
        raise ArgumentError, "a receiver responds to health, #{receiver.class.name} does not" unless
          receiver.respond_to?(:health)

        @receiver = receiver
      end

      # Answers a request: <tt>[status, headers, [body]]</tt> with lowercase header names.
      def call(env)
        method = env["REQUEST_METHOD"]
        unless %w[GET HEAD].include?(method)
          return [METHOD_NOT_ALLOWED, { "allow" => "GET, HEAD", "content-length" => "0" }, [""]]
        end

        current = @receiver.health
        status = current.status.equal?(HealthStatus::UNHEALTHY) ? HTTP_UNAVAILABLE : HTTP_OK
        content = JSON.generate(current.to_mapping)
        headers = { "content-type" => "application/json", "content-length" => content.bytesize.to_s }
        [status, headers, [method == "HEAD" ? "" : content]]
      end

      def inspect
        "#<#{self.class.name} #{@receiver.inspect}>"
      end
    end
  end
end
