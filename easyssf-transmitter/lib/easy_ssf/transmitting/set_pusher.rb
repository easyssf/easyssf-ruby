# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Pushes one SET. A duck type; HttpSetPusher is the one over Faraday.
    module SetPusher
      # Pushes the SET to the endpoint, with the +Authorization+ header its receiver asked for
      # (+nil+ for none), and returns a PushResult. It does not raise for what the receiver or
      # the network does.
      def push(endpoint_url, authorization_header, encoded_set)
        raise NotImplementedError,
              "#{self.class.name} does not implement push(endpoint_url, authorization_header, encoded_set)"
      end
    end
  end
end
