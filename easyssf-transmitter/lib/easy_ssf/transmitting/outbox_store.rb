# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Keeps the entries of the outbox, by issuer, stream and +jti+. Every operation names the
    # issuer: several transmitters may share one store. InMemoryOutbox keeps them for one
    # process; a store in a database is not part of this proof of concept. A duck type.
    module OutboxStore
      # Queues the entry unless the outbox has one for its stream and +jti+, whatever became of
      # that one: a SET is taken once for as long as its entry is kept. Whether it was taken.
      def add(entry)
        raise NotImplementedError, "#{self.class.name} does not implement add(entry)"
      end

      # Whether the outbox has an entry for that SET.
      def has?(issuer, stream_id, jti)
        raise NotImplementedError, "#{self.class.name} does not implement has?(issuer, stream_id, jti)"
      end

      # The entry of that SET, +nil+ if there is none.
      def find(issuer, stream_id, jti)
        raise NotImplementedError, "#{self.class.name} does not implement find(issuer, stream_id, jti)"
      end

      # Keeps what became of an entry, and ends the claim on it; nothing if the entry is gone.
      def save(entry)
        raise NotImplementedError, "#{self.class.name} does not implement save(entry)"
      end

      # Drops an entry.
      def remove(entry)
        raise NotImplementedError, "#{self.class.name} does not implement remove(entry)"
      end

      # The entries of a stream in the order they were queued, of the given statuses or all.
      def of_stream(issuer, stream_id, *statuses)
        raise NotImplementedError, "#{self.class.name} does not implement of_stream(issuer, stream_id, *statuses)"
      end

      # The entries of a transmitter in the order they were queued, of the given statuses or all.
      def all(issuer, *statuses)
        raise NotImplementedError, "#{self.class.name} does not implement all(issuer, *statuses)"
      end

      # The pushed entries that are pending, due and claimed by nobody, in the order they were
      # queued.
      def due(issuer, now)
        raise NotImplementedError, "#{self.class.name} does not implement due(issuer, now)"
      end

      # Claims a pending entry for the holder with that token until the given time, unless
      # another one holds it or the entry is not delivered the way it was read any more
      # (<tt>entry.push</tt>): it may have gone the way of its stream since, and a drainer that
      # pushes would hold an entry that is to be fetched, which nothing moves while it is held.
      # Whether the holder has it now, and pushes it. #save ends the claim.
      def claim(entry, token, expires_at, now)
        raise NotImplementedError, "#{self.class.name} does not implement claim(entry, token, expires_at, now)"
      end

      # Makes what waits for a stream, pending or held, entries that are pushed (+push+) or
      # polled: its stream is delivered in another way now. What is moved is due at once. An
      # entry that is claimed stays as it is and its holder's: a push that is under way is noted
      # when it is over, and the SET is not delivered a second time the other way. With +held+
      # the entries that are claimed are moved as well and are nobody's afterwards: for the
      # holder that finds that an entry is not its to deliver. Returns how many entries were
      # moved.
      def change_delivery(issuer, stream_id, push, now, held: false)
        raise NotImplementedError,
              "#{self.class.name} does not implement change_delivery(issuer, stream_id, push, now, held:)"
      end

      # Drops the entries of a stream; how many there were.
      def delete_stream(issuer, stream_id)
        raise NotImplementedError, "#{self.class.name} does not implement delete_stream(issuer, stream_id)"
      end
    end
  end
end
