# frozen_string_literal: true

module EasySsf
  module Internal
    # The acknowledgements and error reports a Poller keeps itself, for SETs whose +jti+ an
    # acknowledgement store does not keep: by the key the store would keep them under, so that a
    # report reaches the transmitter the SET came from and no other one, should the endpoint
    # change, and bounded for all keys together, as a transmitter that sends such identifiers is
    # broken or hostile. A restart loses them: the transmitter delivers the SET once more, and
    # it is reported then. Safe for concurrent use.
    class UnstoredAcks
      # How many reports are kept, for all the transmitters or endpoints a poller has polled
      # together.
      MAX = 100
      # The longest +jti+ that is sent back to the transmitter. A SET with a longer one is not
      # reported.
      MAX_REPORTED_JTI_LENGTH = 8192

      def initialize
        # by the key and the jti, oldest first
        @acks = {}
        @lock = Mutex.new
      end

      # How many reports wait for the key.
      def size(key)
        @lock.synchronize { @acks.each_key.count { |waiting, _| waiting == key } }
      end

      # The reports that wait for the key, the oldest first, +limit+ at most.
      def pending(key, limit)
        @lock.synchronize { @acks.filter_map { |(waiting, _), ack| ack if waiting == key }.first(limit) }
      end

      # Forgets the reports a request carried, unless one was recorded anew meanwhile.
      def remove(key, sent)
        @lock.synchronize do
          sent.each { |ack| @acks.delete([key, ack.jti]) if @acks[[key, ack.jti]].equal?(ack) }
        end
        nil
      end

      # Keeps a report for the key. Returns <tt>:kept</tt>; <tt>:unreportable</tt> for a +jti+
      # that is longer than MAX_REPORTED_JTI_LENGTH or no Unicode, which cannot be written into
      # a request; <tt>:full</tt> if MAX wait already for this key; and the +jti+ of the report
      # that made room if MAX wait and one of them waits for another key. What waits for another
      # key makes room, the oldest first: with an endpoint that changes it may wait for a
      # transmitter that is not polled any more.
      def keep(key, ack)
        jti = ack.jti
        return :unreportable if jti.length > MAX_REPORTED_JTI_LENGTH || !Unicode.well_formed?(jti)

        @lock.synchronize do
          entry = [key, jti]
          dropped = nil
          if !@acks.key?(entry) && @acks.size >= MAX
            dropped = @acks.each_key.find { |waiting, _| waiting != key }
            next :full if dropped.nil?

            @acks.delete(dropped)
          end
          @acks[entry] = ack
          dropped.nil? ? :kept : dropped[1]
        end
      end
    end
  end
end
