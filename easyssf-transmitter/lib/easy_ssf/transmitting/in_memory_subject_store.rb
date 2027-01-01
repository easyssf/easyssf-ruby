# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Which stream follows or leaves out which subject, in the memory of this process. Safe for
    # concurrent use.
    class InMemorySubjectStore
      include SubjectStore

      def initialize
        @lock = Mutex.new
        @added = Hash.new { |streams, key| streams[key] = {} }
        @removed = Hash.new { |streams, key| streams[key] = {} }
      end

      # Implements SubjectStore.
      def add(issuer, stream_id, subject)
        move(@removed, @added, issuer, stream_id, subject)
      end

      # Implements SubjectStore.
      def remove(issuer, stream_id, subject)
        move(@added, @removed, issuer, stream_id, subject)
      end

      # The subjects the receiver added.
      def added(issuer, stream_id)
        @lock.synchronize { @added[[issuer, stream_id]].values }
      end

      # The subjects the receiver removed.
      def removed(issuer, stream_id)
        @lock.synchronize { @removed[[issuer, stream_id]].values }
      end

      # Implements SubjectStore.
      def added?(issuer, stream_id, keys)
        @lock.synchronize { keys.any? { |key| @added[[issuer, stream_id]].key?(key) } }
      end

      # Implements SubjectStore.
      def removed?(issuer, stream_id, keys)
        @lock.synchronize { keys.any? { |key| @removed[[issuer, stream_id]].key?(key) } }
      end

      # Implements SubjectStore.
      def delete(issuer, stream_id)
        @lock.synchronize do
          @added.delete([issuer, stream_id])
          @removed.delete([issuer, stream_id])
        end
        nil
      end

      private

      def move(from, to, issuer, stream_id, subject)
        key = Transmitting.subject_key(subject)
        @lock.synchronize do
          to[[issuer, stream_id]][key] = subject
          from[[issuer, stream_id]].delete(key)
        end
        nil
      end
    end
  end
end
