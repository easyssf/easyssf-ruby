# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Pushes one SET. A duck type; HttpSetPusher is the one over Faraday.
    module SetPusher
      # Pushes the SET to the endpoint, with the +Authorization+ header its receiver asked for
      # (+nil+ for none), and returns a PushResult. It does not raise for what the receiver or
      # the network does.
      #
      # +headers+ are further headers of the request: the trace context for a receiver whose
      # pushes carry it. The transmitter names them only when there are any, so a pusher that
      # was written without them works for every receiver that is not traced.
      def push(endpoint_url, authorization_header, encoded_set, headers: nil)
        raise NotImplementedError,
              "#{self.class.name} does not implement push(endpoint_url, authorization_header, encoded_set, " \
              "headers: #{headers.inspect})"
      end
    end
  end
end
