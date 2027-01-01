# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Keeps the streams of transmitters. Every operation names the issuer, and a stream
    # identifier is unique for its issuer only: several transmitters may share one store.
    # InMemoryStreamStore keeps them for one process. A duck type.
    module StreamStore
      # Keeps the stream, in place of the one with its identifier.
      def save(stream)
        raise NotImplementedError, "#{self.class.name} does not implement save(stream)"
      end

      # The stream with that identifier, +nil+ if the issuer has none.
      def find(issuer, stream_id)
        raise NotImplementedError, "#{self.class.name} does not implement find(issuer, stream_id)"
      end

      # The streams of a receiver, in the order they were created.
      def of_receiver(issuer, receiver)
        raise NotImplementedError, "#{self.class.name} does not implement of_receiver(issuer, receiver)"
      end

      # The streams of a transmitter, in the order they were created.
      def all(issuer)
        raise NotImplementedError, "#{self.class.name} does not implement all(issuer)"
      end

      # Removes the stream; whether there was one.
      def delete(issuer, stream_id)
        raise NotImplementedError, "#{self.class.name} does not implement delete(issuer, stream_id)"
      end
    end
  end
end
