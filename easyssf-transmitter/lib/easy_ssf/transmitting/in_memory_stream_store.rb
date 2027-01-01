# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Streams by issuer and identifier, in the order they were created, in the memory of this
    # process. Safe for concurrent use.
    class InMemoryStreamStore
      include StreamStore

      def initialize
        @lock = Mutex.new
        @streams = {}
      end

      # Implements StreamStore.
      def save(stream)
        @lock.synchronize { @streams[[stream.issuer, stream.stream_id]] = stream }
        nil
      end

      # Implements StreamStore.
      def find(issuer, stream_id)
        @lock.synchronize { @streams[[issuer, stream_id]] }
      end

      # Implements StreamStore.
      def of_receiver(issuer, receiver)
        all(issuer).select { |stream| stream.receiver == receiver }
      end

      # Implements StreamStore.
      def all(issuer)
        @lock.synchronize { @streams.values.select { |stream| stream.issuer == issuer } }
      end

      # Implements StreamStore.
      def delete(issuer, stream_id)
        @lock.synchronize { !@streams.delete([issuer, stream_id]).nil? }
      end
    end
  end
end
