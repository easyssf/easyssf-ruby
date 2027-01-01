# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The entries of the outbox by issuer, stream and +jti+, in the order they were queued, in
    # the memory of this process: a restart loses what waits. Safe for concurrent use.
    class InMemoryOutbox
      include OutboxStore

      def initialize
        @lock = Mutex.new
        @entries = {}
        @claims = {}
        @sequence = 0
      end

      # Implements OutboxStore.
      def add(entry)
        key = key_of(entry)
        @lock.synchronize do
          next false if @entries.key?(key)

          @entries[key] = entry.with(sequence: @sequence += 1)
          true
        end
      end

      # Implements OutboxStore.
      def has?(issuer, stream_id, jti)
        @lock.synchronize { @entries.key?([issuer, stream_id, jti]) }
      end

      # Implements OutboxStore.
      def find(issuer, stream_id, jti)
        @lock.synchronize { @entries[[issuer, stream_id, jti]] }
      end

      # Implements OutboxStore.
      def save(entry)
        key = key_of(entry)
        @lock.synchronize do
          @claims.delete(key)
          @entries[key] = entry if @entries.key?(key)
        end
        nil
      end

      # Implements OutboxStore.
      def remove(entry)
        key = key_of(entry)
        @lock.synchronize do
          @entries.delete(key)
          @claims.delete(key)
        end
        nil
      end

      # Implements OutboxStore.
      def of_stream(issuer, stream_id, *statuses)
        @lock.synchronize do
          @entries.values.select do |entry|
            entry.issuer == issuer && entry.stream_id == stream_id &&
              (statuses.empty? || statuses.include?(entry.status))
          end
        end
      end

      # Implements OutboxStore.
      def all(issuer, *statuses)
        @lock.synchronize do
          @entries.values.select do |entry|
            entry.issuer == issuer && (statuses.empty? || statuses.include?(entry.status))
          end
        end
      end

      # Implements OutboxStore.
      def due(issuer, now)
        @lock.synchronize do
          @entries.filter_map do |key, entry|
            next unless entry.issuer == issuer && entry.push && entry.status.equal?(EntryStatus::PENDING)
            next unless entry.next_attempt_at.nil? || entry.next_attempt_at <= now
            next if @claims.key?(key) && @claims[key][1] > now

            entry
          end
        end
      end

      # Implements OutboxStore.
      def claim(entry, token, expires_at, now)
        key = key_of(entry)
        @lock.synchronize do
          current = @entries[key]
          next false if current.nil? || !current.status.equal?(EntryStatus::PENDING) || current.push != entry.push

          held = @claims[key]
          next false if !held.nil? && held[0] != token && held[1] > now

          @claims[key] = [token, expires_at]
          true
        end
      end

      # Implements OutboxStore.
      def change_delivery(issuer, stream_id, push, now, held: false)
        @lock.synchronize do
          moved = 0
          @entries.each do |key, entry|
            next if key[0] != issuer || key[1] != stream_id || entry.push == push
            next unless [EntryStatus::PENDING, EntryStatus::HELD].include?(entry.status)

            claim = @claims[key]
            next if !held && !claim.nil? && claim[1] > now

            @claims.delete(key)
            @entries[key] = entry.with(push: push, next_attempt_at: nil)
            moved += 1
          end
          moved
        end
      end

      # Implements OutboxStore.
      def delete_stream(issuer, stream_id)
        @lock.synchronize do
          keys = @entries.keys.select { |key| key[0] == issuer && key[1] == stream_id }
          keys.each do |key|
            @entries.delete(key)
            @claims.delete(key)
          end
          keys.length
        end
      end

      private

      def key_of(entry)
        [entry.issuer, entry.stream_id, entry.jti]
      end
    end
  end
end
