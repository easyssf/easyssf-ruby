# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The outbox of a transmitter as whoever operates it sees it, an administration console or a
    # job: how much waits, which SETs were given up and why, and what to do about them. It looks
    # at the entries of one issuer in an outbox that several transmitters may share.
    # Transmitter#outbox_administration is the one of a transmitter. The port of
    # +SsfOutboxAdministration+ of the Java proof of concept.
    #
    # An entry is named by the identifier of its stream and the +jti+ of its SET, as a pair. An
    # entry is a signed SET, which may hold personal data: whatever shows entries to people
    # should leave <tt>OutboxEntry#encoded_set</tt> out.
    class OutboxAdministration
      SETTLED = [EntryStatus::DELIVERED, EntryStatus::DEAD_LETTER].freeze
      private_constant :SETTLED

      # +store+ is the outbox, +issuer+ the issuer of the transmitter whose entries are looked
      # at. +requeued+ is called when entries were queued anew, to have them delivered at once
      # and not when the outbox is next looked through; +clock+ tells the time; +authorizer+
      # says whether the caller may do an operation (see ALLOW_ALL, the default): it is asked
      # with the issuer, and with the receiver and the stream as well where one entry is looked
      # at.
      #
      # Raises ArgumentError if the issuer is empty.
      def initialize(store, issuer, requeued: nil, clock: nil, authorizer: nil)
        raise ArgumentError, "issuer must not be empty" if Claims.blank?(issuer)

        @store = store
        @issuer = issuer
        @requeued = requeued
        @clock = clock || -> { Time.now.utc }
        @authorizer = authorizer || ALLOW_ALL
        freeze
      end

      # How many entries the transmitter has in each status (a Hash by EntryStatus), of the
      # pushed ones or of the polled ones; a status without entries is missing.
      def counts(push)
        check(TransmitterOperation::OUTBOX_READ)
        @store.all(@issuer).select { |entry| entry.push == push }.map(&:status).tally
      end

      # The entries of the transmitter in that status, oldest first, +limit+ at most.
      def entries(push, status, limit)
        check(TransmitterOperation::OUTBOX_READ)
        return [] unless limit.positive?

        @store.all(@issuer, status).select { |entry| entry.push == push }.first(limit)
      end

      # The SETs that were given up, oldest first, each with the error of its last attempt.
      def dead_letters(push, limit)
        entries(push, EntryStatus::DEAD_LETTER, limit)
      end

      # The entry of that SET, +nil+ if the transmitter has none.
      def entry(stream_id, jti)
        entry = @store.find(@issuer, stream_id, jti)
        # before the answer: whoever may not look does not learn whether it is there
        context = AuthorizationContext.new(issuer: @issuer, receiver: entry&.receiver,
                                           stream_id: entry.nil? ? nil : stream_id)
        Transmitting.authorize(@authorizer, TransmitterOperation::OUTBOX_READ, context)
        entry
      end

      # Queues entries anew that were given up or delivered: they are tried as if they had just
      # been queued, with all their attempts. What is pushed is pushed at once; what is polled is
      # there for the next poll request. An entry that still waits is left as it is, and so are
      # the entries of other transmitters. +ids+ are pairs of stream identifier and +jti+.
      # Returns how many were queued anew.
      #
      # A SET that was delivered and is queued anew is delivered twice: the receiver knows it by
      # its +jti+.
      def retry(push, ids)
        check(TransmitterOperation::OUTBOX_RETRY)
        now = @clock.call
        queued = ids.uniq.count do |stream_id, jti|
          entry = @store.find(@issuer, stream_id, jti)
          next false if entry.nil? || entry.push != push || !SETTLED.include?(entry.status)

          @store.save(entry.with(status: EntryStatus::PENDING, attempts: 0, queued_at: now, next_attempt_at: nil,
                                 settled_at: nil, last_error: nil, cause: nil))
          true
        end
        @requeued&.call if queued.positive?
        queued
      end

      # Removes entries for good, whatever their status: an operator has looked at them. An entry
      # that is under way is removed as well; its delivery is not recorded then. Entries of other
      # transmitters are left alone. Returns how many were removed.
      def delete(push, ids)
        check(TransmitterOperation::OUTBOX_DELETE)
        ids.uniq.count do |stream_id, jti|
          entry = @store.find(@issuer, stream_id, jti)
          next false if entry.nil? || entry.push != push

          @store.remove(entry)
          true
        end
      end

      private

      def check(operation)
        Transmitting.authorize(@authorizer, operation, AuthorizationContext.new(issuer: @issuer))
      end
    end
  end
end
