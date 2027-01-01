# frozen_string_literal: true

module EasySsf
  module Transmitting
    # How a Transmitter delivers what is in its outbox: the drainer that pushes the SETs that are
    # due (RFC 8935), and the answer to a poll (RFC 8936). A part of Transmitter, in a file of
    # its own; it uses the stores, the settings and the locks of the transmitter it is included
    # in.
    module Delivery
      # How long a SET of a stream that is polled by now is put off if it could not be handed
      # over to the poll at once.
      HAND_OVER_DELAY = 5
      # How often a poll reads again for the places that SETs of an earlier generation took.
      MAX_POLL_READS = 3
      # What a TransmitterMetrics is told of a push, by what became of it.
      PUSH_METRIC = {
        PushOutcome::DELIVERED => PushMetricOutcome::DELIVERED,
        PushOutcome::REFUSED => PushMetricOutcome::REFUSED,
        PushOutcome::RETRY_AFTER => PushMetricOutcome::DEFERRED,
        PushOutcome::FAILED => PushMetricOutcome::RETRY
      }.freeze
      private_constant :HAND_OVER_DELAY, :MAX_POLL_READS, :PUSH_METRIC

      # Pushes the SETs that are due, one per request and the SETs of one stream in the order
      # they were queued, and records what became of each. After a failure the other SETs of
      # that stream are left for the next tick: a receiver that is down is tried once per tick,
      # not once per SET. Returns how many were delivered.
      def drain
        @draining.synchronize do
          tidy
          delivered = 0
          failed = Set.new
          @outbox.due(issuer, @clock.call).each do |due|
            next if failed.include?(due.stream_id) || uncommitted?(due)

            case push_entry(due)
            when :delivered then delivered += 1
            when :failed then failed << due.stream_id
            end
          end
          delivered
        end
      end

      # Answers a poll request (RFC 8936, section 2): takes the acknowledgements and the errors
      # the receiver reports, and hands out the SETs that wait, at once. A SET that was
      # acknowledged is delivered; one the receiver reports an error for is given up and not sent
      # again. Returns the body of the response, a Hash.
      #
      # A paused or disabled stream hands out only the events that are about the stream itself.
      # SETs that were queued before the stream was disabled are dropped, and the poll reads
      # again for the places they took, a bounded number of times, and builds its answer from the
      # last read only.
      def poll(receiver, stream_id, body)
        stream = stream_of(receiver, stream_id)
        raise StreamManagementError.new(404, "not_found", "The stream is not polled") if stream.push?

        now = @clock.call
        acknowledged, rejected = settle(stream, body, now)
        max_events = body.fetch("maxEvents", @settings.max_poll_events)
        raise invalid("maxEvents must be a number, 0 or more") unless max_events.is_a?(Integer) && !max_events.negative?

        limit = [max_events, @settings.max_poll_events].min
        sets = {}
        more = false
        dropped = false
        MAX_POLL_READS.times do
          # the answer is built from the last read only
          sets = {}
          waiting = waiting(stream.stream_id)
          dropped = false
          waiting.first(limit).each do |entry|
            # the stream as it is now: it may have been disabled since the SET was queued
            if deliverable?(entry, @stream_store.find(issuer, stream.stream_id), now)
              sets[entry.jti] = entry.encoded_set
            else
              dropped = true
            end
          end
          more = waiting.length > limit
          break unless dropped
        end
        # what was dropped in the last read may have left places: the receiver asks again
        more ||= waiting(stream.stream_id).length > limit if dropped
        @metrics.polled(issuer, stream.receiver, sets.length, acknowledged, rejected)
        { "sets" => sets, "moreAvailable" => more }
      end

      private

      def give_up(entry, cause, error, now)
        @outbox.save(entry.with(status: EntryStatus::DEAD_LETTER, cause: cause, last_error: error, settled_at: now))
        @metrics.dead_lettered(issuer, entry.receiver, entry.push ? "push" : "poll", cause.to_s)
        @logger.warn do
          "Gave up the SET #{entry.jti} of stream #{entry.stream_id}: #{error} cause=#{cause}"
        end
      end

      # Whether an entry may go out now; what may not is put where it belongs: dropped for a
      # stream that is disabled or was since the entry was queued, held for a paused one.
      def deliverable?(entry, stream, now)
        if stream.nil?
          give_up(entry, DeadLetterCause::ORPHANED, "the stream is gone", now)
          return false
        end
        return true if entry.about_stream

        if stream.state.equal?(StreamState::DISABLED) || entry.generation < stream.generation
          # a disabled stream keeps nothing for later, also not what was queued before it
          @outbox.remove(entry)
          return false
        end
        if stream.state.equal?(StreamState::PAUSED)
          @outbox.save(entry.with(status: EntryStatus::HELD))
          return false
        end
        true
      end

      # The drainer found a SET that waits to be pushed for a stream that is polled by now: the
      # stream was changed while the SET was being queued, so that the change did not see it.
      # What waits for the stream is put right as for any change of it, under the lock streams
      # are changed under and for the stream as it is then; the entry the drainer holds goes
      # with the others. If the lock is not to be had, somebody is changing a stream: the SET is
      # put off and looked at again. So it is if the hand-over fails, a store that is away for a
      # moment: that is no attempt to push and costs none, and the SETs of the other streams go
      # out.
      def hand_over(entry, now)
        reason = "the stream is polled now, the SET is handed over"
        begin
          put_right_what_waits(entry.stream_id)
        rescue StandardError => e
          # by its class: the message of a store may name its database
          reason = "the stream is polled now, the SET could not be handed over: #{Uris.type_name(e)}"
        end
        held = @outbox.find(issuer, entry.stream_id, entry.jti)
        return unless !held.nil? && held.push && held.status.equal?(EntryStatus::PENDING)

        # not moved: looked at again, and the claim on it ends
        @outbox.save(held.with(next_attempt_at: now + HAND_OVER_DELAY, last_error: reason))
      end

      def put_right_what_waits(stream_id)
        name = Transmitting.streams_lock_name(issuer)
        holder = SecureRandom.hex(16)
        return unless @lock.try_acquire(name, holder, self.class.const_get(:LOCK_LEASE))

        begin
          current = @stream_store.find(issuer, stream_id)
          if current.nil?
            @outbox.delete_stream(issuer, stream_id)
          else
            # the entry this drainer holds as well: it is not its to deliver
            move_waiting(current, held: true)
            reconcile(current)
          end
        ensure
          @lock.release(name, holder)
        end
      end

      # What waits for a stream under the other delivery method goes the way of the stream. An
      # entry that is claimed stays for a change of the stream, as a push may be under way for
      # it: it is moved with +held+, by the drainer that found one of its own to be of a stream
      # that is not pushed to any more.
      def move_waiting(stream, held: false)
        @outbox.change_delivery(issuer, stream.stream_id, stream.push?, @clock.call, held: held)
      end

      # Pushes one entry that is due and records what became of it: <tt>:delivered</tt>,
      # <tt>:failed</tt> if the other SETs of its stream are to wait for the next tick, +nil+
      # otherwise.
      def push_entry(due)
        now = @clock.call
        # what was read may have changed while another SET was pushed
        entry = @outbox.find(issuer, due.stream_id, due.jti)
        return nil if entry.nil? || !entry.status.equal?(EntryStatus::PENDING)
        return nil unless @outbox.claim(entry, @node, now + @outbox_settings.claim_lease, now)

        stream = @stream_store.find(issuer, entry.stream_id)
        @metrics.pushed(issuer, entry.receiver, PushMetricOutcome::ORPHANED, 0) if stream.nil?
        return nil unless deliverable?(entry, stream, now)

        delivery = stream.request.delivery
        unless stream.push?
          # not given up: the SET is one of the stream, which is polled by now
          hand_over(entry, now)
          return nil
        end
        # asked again right before every push: a URL that was allowed may not be any more
        refusal = push_refusal(delivery.endpoint_url, stream.receiver)
        unless refusal.nil?
          @metrics.pushed(issuer, stream.receiver, PushMetricOutcome::NOT_ALLOWED, 0)
          give_up(entry, DeadLetterCause::HANDLER, "the push endpoint is not allowed: #{refusal}", now)
          return nil
        end
        record(entry, observed_push(stream, delivery, entry))
      end

      # One push, as the tracer and the metrics see it.
      def observed_push(stream, delivery, entry)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        observed = QueuedSet.new(issuer: issuer, receiver: stream.receiver, stream_id: entry.stream_id,
                                 jti: entry.jti, event_type: entry.event_type)
        result = nil
        @observations.push(observed, entry.trace || {}) do |observation|
          result = push(observed, delivery, entry)
          observation.outcome = PUSH_METRIC.fetch(result.outcome)
        end
        @metrics.pushed(issuer, stream.receiver, PUSH_METRIC.fetch(result.outcome),
                        Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
        result
      end

      # Pushes one SET, with the trace context among the headers of the request where the
      # registration of the receiver says that its pushes carry it.
      def push(observed, delivery, entry)
        authorization = delivery.authorization_header
        unless Claims.blank?(authorization)
          # the stream has what stands for the header: the header is asked for right before the
          # push. Where secrets are kept may be away for a moment; a SET is never pushed without
          # the header its receiver asked for
          authorization = resolved(observed, authorization)
          return authorization if authorization.is_a?(PushResult)
        end
        if receiver_registration(observed.receiver)&.trace_propagation
          # agreed with this receiver: its pushes carry the trace of the transmitter
          result = nil
          @observations.sending(observed) do |headers|
            traced = Internal.trace_of(headers)
            result = if traced.empty?
                       @pusher.push(delivery.endpoint_url, authorization, entry.encoded_set)
                     else
                       @pusher.push(delivery.endpoint_url, authorization, entry.encoded_set, headers: traced)
                     end
          end
          result
        else
          @pusher.push(delivery.endpoint_url, authorization, entry.encoded_set)
        end
      rescue StandardError => e
        # A pusher of the application that raises: a push that failed, named by its class in
        # the log and with the entry, as its message may name the push endpoint with its query
        PushResult.new(outcome: PushOutcome::FAILED, error: Uris.type_name(e))
      end

      # The header of the pushes of a stream for what stands for it; a PushResult if it is not
      # to be had.
      def resolved(observed, reference)
        context = SecretContext.new(issuer: issuer, receiver: observed.receiver, stream_id: observed.stream_id)
        header = @secrets.resolve(context, reference)
        return header unless Claims.blank?(header)

        PushResult.new(outcome: PushOutcome::FAILED,
                       error: "the authorization of the push could not be had: it is gone")
      rescue StandardError => e
        PushResult.new(outcome: PushOutcome::FAILED,
                       error: "the authorization of the push could not be had: #{Uris.type_name(e)}")
      end

      # Records what became of a push.
      def record(entry, result)
        now = @clock.call
        current = @outbox.find(issuer, entry.stream_id, entry.jti)
        return nil if current.nil? # its stream was deleted or disabled meanwhile

        if [PushOutcome::FAILED, PushOutcome::RETRY_AFTER].include?(result.outcome)
          case stream_after_a_failure(current, now)
          when :unknown then return :failed
          when :polled then return nil
          end
        end

        case result.outcome
        when PushOutcome::DELIVERED
          @outbox.save(current.with(status: EntryStatus::DELIVERED, settled_at: now, last_error: nil))
          :delivered
        when PushOutcome::REFUSED
          # given up also where its stream became polled: the receiver has seen it
          give_up(current, DeadLetterCause::HANDLER, result.error, now)
          nil
        when PushOutcome::RETRY_AFTER
          @outbox.save(current.with(next_attempt_at: now + result.retry_after, last_error: result.error))
          :failed
        else
          retry_later(current, result, now)
          :failed
        end
      end

      # A push that failed is tried again by the rules of a push, and given up by them. None of
      # that is for a stream that became a polled one while the push was under way: the change
      # left the entry to this drainer, which looks at the stream once more and hands the SET
      # over (<tt>:polled</tt>). <tt>:unknown</tt> if the stream could not be read: the SET is
      # put off without an attempt counted, as the attempt that would be counted may be the last
      # one of a SET that is to be fetched. +nil+ for a stream that is still pushed to.
      def stream_after_a_failure(current, now)
        begin
          stream = @stream_store.find(issuer, current.stream_id)
        rescue StandardError => e
          @outbox.save(
            current.with(next_attempt_at: now + HAND_OVER_DELAY,
                         last_error: "the push failed and the stream could not be read: #{Uris.type_name(e)}")
          )
          return :unknown
        end
        return nil if stream.nil? || stream.push?

        hand_over(current, now)
        :polled
      end

      def retry_later(current, result, now)
        attempts = current.attempts + 1
        if attempts >= @outbox_settings.max_attempts
          give_up(current.with(attempts: attempts), DeadLetterCause::ATTEMPTS_EXHAUSTED, result.error, now)
        else
          @outbox.save(
            current.with(attempts: attempts, next_attempt_at: now + @outbox_settings.backoff[attempts - 1],
                         last_error: result.error)
          )
        end
      end

      def tidy
        now = @clock.call
        settings = @outbox_settings
        @outbox.all(issuer).each do |entry|
          kept = { EntryStatus::DELIVERED => settings.delivered_retention,
                   EntryStatus::DEAD_LETTER => settings.dead_letter_retention }[entry.status]
          if !kept.nil? && !entry.settled_at.nil? && now - entry.settled_at > kept
            @outbox.remove(entry)
          elsif entry.status.equal?(EntryStatus::PENDING) && !entry.push &&
                now - entry.queued_at > settings.pending_max_age
            give_up(entry, DeadLetterCause::PENDING_MAX_AGE, "nobody fetched the SET", now)
          end
        end
      end

      # Takes the acknowledgements and the errors a poll request reports; how many of each
      # counted.
      def settle(stream, body, now)
        ack = body["ack"]
        errors = body["setErrs"]
        raise invalid("ack must be an array of strings") unless ack.nil? || (ack.is_a?(Array) && ack.all?(String))
        raise invalid("setErrs must be an object") unless errors.nil? || errors.is_a?(Hash)

        acknowledged = (ack || []).count do |jti|
          entry = @outbox.find(issuer, stream.stream_id, jti)
          next false unless !entry.nil? && entry.status.equal?(EntryStatus::PENDING)

          @outbox.save(entry.with(status: EntryStatus::DELIVERED, settled_at: now))
          true
        end
        rejected = (errors || {}).count do |jti, error|
          entry = @outbox.find(issuer, stream.stream_id, jti)
          next false unless !entry.nil? && entry.status.equal?(EntryStatus::PENDING)

          # the description is text of the receiver; the code is kept if it is known
          code = EasySsf.known_error_code(error.is_a?(Hash) ? error["err"] : nil) || ErrorCode::INVALID_REQUEST
          give_up(entry, DeadLetterCause::RECEIVER_ERROR, "the receiver reported #{code}", now)
          true
        end
        [acknowledged, rejected]
      end

      # The SETs of a stream that wait to be fetched, without those of a transaction that has
      # not committed and without those that wait to be pushed: a push may be under way for one
      # of a stream that was pushed to until a moment ago, and the drainer hands over what is
      # left of them.
      def waiting(stream_id)
        @outbox.of_stream(issuer, stream_id, EntryStatus::PENDING).reject { |entry| entry.push || uncommitted?(entry) }
      end
    end
  end
end
