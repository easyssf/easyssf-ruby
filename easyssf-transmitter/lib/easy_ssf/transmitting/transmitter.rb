# frozen_string_literal: true

require "digest"
require "logger"
require "securerandom"

module EasySsf
  module Transmitting
    # A minimal SSF transmitter for one issuer: it keeps the streams of its receivers (SSF 1.0,
    # section 8.1), signs one SET per event and stream (RFC 8417) and delivers it through an
    # outbox, pushed (RFC 8935) or polled (RFC 8936). Everything is in memory unless the stores
    # given say otherwise. A proof of concept, the port of +SsfTransmitter+ of the Java library
    # and of +Transmitter+ of the Python port, on the same terms: not published, and its API may
    # change in any release.
    #
    # The methods that take the name of a +receiver+ are the stream management API as an
    # Endpoints object calls it for an authenticated receiver: they raise StreamManagementError
    # with the HTTP status for a request they refuse. #publish, #set_status, #remove_stream and
    # #verify_stream are for the application.
    #
    # Safe for concurrent use. #start starts a thread that pushes what is due; #stop signals it
    # and waits for it.
    class Transmitter
      include Delivery

      # How long a change of a stream waits for the lock of the streams before it is refused.
      LOCK_WAIT = 10
      private_constant :LOCK_WAIT

      # What makes this transmitter, a Settings.
      attr_reader :settings
      # The outbox, an OutboxStore: what waits, what was delivered and what was given up.
      attr_reader :outbox
      # The streams, a StreamStore.
      attr_reader :stream_store

      # +settings+ are the Settings; +signer+ signs the SETs, a Signing::Signer, whose public key
      # is the JWK Set. The parts, all optional:
      #
      # +http_client+:: the Faraday::Connection SETs are pushed with; a new one with the default
      #                 adapter and no middleware if +nil+. It must not follow redirects.
      # +streams+, +subjects+, +outbox+:: the stores; in memory if +nil+.
      # +outbox_settings+:: the numbers of the outbox, an OutboxSettings.
      # +pusher+:: pushes one SET, a SetPusher; an HttpSetPusher over +http_client+ if +nil+.
      # +push_endpoint_policy+:: says where the transmitter pushes, see PushEndpointPolicy; the
      #                          standard one with the +insecure_push_endpoint_urls+ of the
      #                          settings if +nil+.
      # +after_commit+:: is given what to do once the transaction of the caller has committed,
      #                  a callable, and calls it then: what pushes a SET that was published in
      #                  a transaction after the commit and not before. Anything that responds
      #                  to +call+; calls it at once if +nil+, for an application without a
      #                  transaction.
      # +clock+:: tells the time, a callable that returns a Time.
      # +logger+:: where the transmitter logs; a Logger on +$stderr+ at +WARN+ if +nil+.
      def initialize(settings, signer, http_client: nil, streams: nil, subjects: nil, outbox: nil, outbox_settings: nil,
                     pusher: nil, push_endpoint_policy: nil, after_commit: nil, clock: nil, logger: nil)
        @settings = settings
        @signer = signer
        @stream_store = streams || InMemoryStreamStore.new
        @subjects = subjects || InMemorySubjectStore.new
        @outbox = outbox || InMemoryOutbox.new
        @outbox_settings = outbox_settings || OutboxSettings.new
        @pusher = pusher || HttpSetPusher.new(http_client || Faraday.new, timeout: @outbox_settings.push_timeout)
        @policy = push_endpoint_policy || PushEndpointPolicy.standard(settings.insecure_push_endpoint_urls)
        @after_commit = after_commit || :call.to_proc
        @clock = clock || -> { Time.now.utc }
        @logger = logger || Logger.new($stderr, level: Logger::WARN)
        # what this drainer claims the SETs it pushes with
        @node = SecureRandom.hex(16)
        # the streams are changed under it
        @streams_lock = StreamsLock.new
        # one drain at a time
        @draining = Mutex.new
        # guards the run of the drainer and what was queued in a transaction that has not
        # committed yet, by stream and jti: in a database such an entry is not there for
        # others, here it is kept from them
        @mutex = Mutex.new
        @wake = ConditionVariable.new
        @uncommitted = Set.new
        @run = nil
      end

      # The issuer.
      def issuer
        @settings.issuer
      end

      # The transmitter metadata (SSF 1.0, section 7.1), as the claims of the document.
      def metadata
        @settings.metadata.claims
      end

      # The JWK Set with the key the SETs are signed with.
      def jwks
        { "keys" => [@signer.public_jwk] }
      end

      # -- the drainer --------------------------------------------------------------------------

      # One run of the drainer: its thread, whether #stop ended it and whether it was woken.
      Run = Struct.new(:thread, :stopped, :woken)
      private_constant :Run

      # Starts the drainer of the outbox, which pushes what is due when a SET is queued and every
      # <tt>OutboxSettings#interval</tt>, and puts right what waits for streams whose status
      # changed while nothing ran (#reconcile_streams). Returns at once; calling it again has no
      # effect.
      def start
        @mutex.synchronize do
          return self unless @run.nil?

          reconcile_streams
          run = @run = Run.new(nil, false, false)
          run.thread = Thread.new { drain_until_stopped(run) }
          run.thread.name = "easyssf-transmitter-outbox"
          run.thread.report_on_exception = false
        end
        self
      end

      # Ends the drainer and waits for it. What waits in the outbox stays there.
      def stop
        run = @mutex.synchronize do
          stopped = @run
          @run = nil
          unless stopped.nil?
            stopped.stopped = true
            @wake.broadcast
          end
          stopped
        end
        run&.thread&.join
        nil
      end

      # Whether the drainer runs.
      def running?
        @mutex.synchronize { !@run.nil? }
      end

      # -- stream management: SSF 1.0, section 8.1.1 ----------------------------------------------

      # Creates the stream of a receiver (+POST+, section 8.1.1.1). +body+ is the parsed body of
      # the request; the members the transmitter supplies are ignored. Returns the
      # StreamConfiguration.
      #
      # Raises StreamManagementError: 400 for a request that cannot be taken, with the member
      # that is wrong; 409 if the receiver has a stream already.
      def create_stream(receiver, body)
        changing_streams do
          request = checked(receiver, parse(body))
          check_one_stream(receiver, request)
          stream = Stream.new(
            issuer: issuer, stream_id: SecureRandom.urlsafe_base64(16), receiver: receiver, request: request,
            events_delivered: delivered(receiver, request), created_at: @clock.call
          )
          @stream_store.save(stream)
          configuration(stream)
        end
      end

      # The configuration of a stream (+GET+ with +stream_id+, section 8.1.1.2).
      def stream(receiver, stream_id)
        configuration(stream_of(receiver, stream_id))
      end

      # The streams of a receiver (+GET+ without +stream_id+).
      def streams(receiver)
        @stream_store.of_receiver(issuer, receiver).map { |stream| configuration(stream) }
      end

      # Changes the members of a stream the request names (+PATCH+, section 8.1.1.3); the
      # members the transmitter supplies have to match if they are named.
      def update_stream(receiver, body)
        changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          check_supplied(stream, body)
          changes = parse(body)
          changed(stream, stream.request.merge(changes))
        end
      end

      # Replaces what the receiver asked of a stream (+PUT+, section 8.1.1.4).
      def replace_stream(receiver, body)
        changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          check_supplied(stream, body)
          changed(stream, parse(body))
        end
      end

      # Deletes a stream (+DELETE+, section 8.1.1.5) with what waits for it.
      def delete_stream(receiver, stream_id)
        changing_streams { delete(stream_of(receiver, stream_id)) }
        nil
      end

      # Deletes a stream as the application decides, with what waits for it and what its
      # receiver registered. The receiver is not told: there is no event for it, its next
      # request for the stream is answered with 404.
      #
      # Raises KeyError if there is no such stream.
      def remove_stream(stream_id)
        changing_streams { delete(existing(stream_id)) }
        nil
      end

      # -- status: section 8.1.2 ----------------------------------------------------------------

      # The status of a stream (section 8.1.2.1), a StreamStatus.
      def status(receiver, stream_id)
        status_of(stream_of(receiver, stream_id))
      end

      # Sets the status of a stream as its receiver asks (section 8.1.2.2).
      def update_status(receiver, body)
        changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          status = body["status"]
          reason = body["reason"]
          if !status.is_a?(String) || StreamState.from_value(status).nil?
            raise invalid("status must be one of #{StreamState.names.join(", ")}")
          end
          raise invalid("reason must be a string") unless reason.nil? || reason.is_a?(String)

          status_of(apply_status(stream, status, reason))
        end
      end

      # Sets the status of a stream as the application decides, and tells its receiver with a
      # stream updated event (section 8.1.5), which goes out whatever the status is. A stream
      # that has the status already is left as it is, and no event is sent. +state+ is a
      # StreamState or its name.
      #
      # Raises KeyError if there is no such stream.
      def set_status(stream_id, state, reason: nil)
        state = StreamState.of(state)
        changing_streams do
          stream = existing(stream_id)
          next status_of(stream) if stream.status == state.value

          changed = apply_status(stream, state.value, reason)
          queue(changed, StreamEvent.updated(state.value, reason), Subjects.opaque(stream_id))
          @after_commit.call(method(:wake_drainer))
          status_of(changed)
        end
      end

      # Puts what waits for every stream as the status of the stream says: for what a process
      # that stopped between queuing a SET and looking at its stream again left.
      def reconcile_streams
        @stream_store.all(issuer).each { |stream| reconcile(stream) }
        now = @clock.call
        @outbox.all(issuer, EntryStatus::PENDING, EntryStatus::HELD).each do |entry|
          next unless @stream_store.find(issuer, entry.stream_id).nil?

          give_up(entry, DeadLetterCause::ORPHANED, "the stream is gone", now)
        end
        nil
      end

      # -- subjects: section 8.1.3 ----------------------------------------------------------------

      # Adds a subject to a stream (section 8.1.3.2). +verified+ is ignored.
      def add_subject(receiver, body)
        stream, subject = subject_of(receiver, body)
        @subjects.add(issuer, stream.stream_id, subject)
        nil
      end

      # Removes a subject from a stream (section 8.1.3.3).
      def remove_subject(receiver, body)
        stream, subject = subject_of(receiver, body)
        @subjects.remove(issuer, stream.stream_id, subject)
        nil
      end

      # -- verification: section 8.1.4 ------------------------------------------------------------

      # Queues a verification event for a stream, with the +state+ of the request (section
      # 8.1.4.2). It follows the status of the stream like any other event: the one for a paused
      # stream waits until the stream is enabled, a request for a disabled stream does nothing.
      #
      # Raises StreamManagementError: 429 with how long to wait if the receiver asked less than
      # +min_verification_interval+ ago.
      def request_verification(receiver, body)
        changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          state = body["state"]
          raise invalid("state must be a string") unless state.nil? || state.is_a?(String)
          next if stream.state.equal?(StreamState::DISABLED)

          now = @clock.call
          interval = @settings.min_verification_interval
          last = stream.last_verification_at
          if interval.positive? && !last.nil? && now - last < interval
            raise StreamManagementError.new(
              429, "too_many_requests", "A verification was asked for less than min_verification_interval ago",
              retry_after: interval - (now - last)
            )
          end
          stream = stream.with(last_verification_at: now)
          @stream_store.save(stream)
          queue(stream, StreamEvent.verification(state), Subjects.opaque(stream.stream_id))
          @after_commit.call(method(:wake_drainer))
        end
        nil
      end

      # Queues a verification event nobody asked for, which has no +state+ (section 8.1.4) and
      # does not count for the interval.
      #
      # Raises KeyError if there is no such stream.
      def verify_stream(stream_id)
        stream = existing(stream_id)
        return if stream.state.equal?(StreamState::DISABLED)

        queue(stream, StreamEvent.verification, Subjects.opaque(stream.stream_id))
        @after_commit.call(method(:wake_drainer))
        nil
      end

      # -- publishing ---------------------------------------------------------------------------

      # Publishes an event about a subject: a signed SET for every stream that delivers its type
      # and gets the events of the subject, queued in the outbox and pushed after the commit of
      # the caller's transaction, or fetched with the next poll. Returns a Publication.
      #
      # The SET is queued at once, with the transaction of the caller, and kept from the drainer
      # and from polls until +after_commit+ ran its task: it is pushed after the commit and not
      # before. A push that fails then is tried again by a later tick of the drainer.
      #
      # A SET is queued by what its stream is: held for a paused stream, due for an enabled one,
      # none for a disabled one. It carries the generation of the stream, so that one that turns
      # up after the stream was disabled and enabled again is dropped instead of delivered.
      #
      # +event+ is the event, of any family (an Event); GenericEvent for a type of the
      # application. +subject+ is the subject identifier, the +sub_id+ of the SETs.
      # +idempotency_key+ names what happened, so that a repeated publication is the same SET
      # with the same +jti+ for each stream, which the outbox takes once for as long as it keeps
      # the entry; +nil+ makes a new SET every time. +txn+ is the transaction id that correlates
      # the SETs of one occurrence (RFC 8417, section 2.2); a new one if +nil+.
      #
      # Raises ArgumentError if the subject is no subject identifier, or the SET of the event is
      # larger than <tt>Settings#max_set_size</tt>.
      def publish(event, subject, idempotency_key: nil, txn: nil)
        unless subject.is_a?(Hash) && !subject.empty?
          raise ArgumentError, "the subject of an event must be a subject identifier"
        end

        txn = EasySsf.new_jti if Claims.blank?(txn)
        queued = []
        duplicates = []
        @stream_store.all(issuer).each do |stream|
          next unless gets?(stream, event, subject)

          jti = Claims.blank?(idempotency_key) ? EasySsf.new_jti : jti_of(idempotency_key, event.event_type, stream)
          # the SET it was the first time: nothing to sign, and no second event
          taken = !@outbox.has?(issuer, stream.stream_id, jti) && queue(stream, event, subject, jti: jti, txn: txn)
          taken ? queued << [stream.stream_id, jti] : duplicates << stream.stream_id
        end
        unless queued.empty?
          @mutex.synchronize { @uncommitted.merge(queued) }
          @after_commit.call(lambda do
            @mutex.synchronize { @uncommitted.subtract(queued) }
            wake_drainer
          end)
        end
        Publication.new(txn: txn, queued: queued, duplicates: duplicates)
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} issuer=#{issuer.inspect} running=#{running?}>"
      end

      private

      # The body of the thread.
      def drain_until_stopped(run)
        loop do
          @mutex.synchronize do
            return if run.stopped

            run.woken = false
          end
          begin
            drain
          rescue StandardError => e # the next tick tries again
            # the words of easyssf, the class of anything else, and no backtrace
            @logger.warn { "Could not deliver the SETs of #{issuer}: #{Uris.reason_of(e)}" }
          end
          return unless pause(run, @outbox_settings.interval)
        end
      end

      # Waits for the given seconds, until a SET is queued or until stop ends the run; +false+
      # if the run was stopped.
      def pause(run, seconds)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
        @mutex.synchronize do
          until run.stopped || run.woken
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            break unless remaining.positive?

            @wake.wait(@mutex, remaining)
          end
          !run.stopped
        end
      end

      def wake_drainer
        @mutex.synchronize do
          @run&.woken = true
          @wake.broadcast
        end
      end

      def uncommitted?(entry)
        @mutex.synchronize { @uncommitted.include?([entry.stream_id, entry.jti]) }
      end

      def invalid(description)
        StreamManagementError.new(400, ErrorCode::INVALID_REQUEST, description)
      end

      # Holds the lock the streams of this transmitter are changed under. A change that does not
      # get it in time is refused with 409: the receiver tries again.
      def changing_streams
        unless @streams_lock.acquire(LOCK_WAIT)
          raise StreamManagementError.new(409, "conflict",
                                          "The streams of the transmitter are being changed, try again")
        end

        begin
          yield
        ensure
          @streams_lock.release
        end
      end

      def parse(body)
        StreamRequest.parse(body)
      rescue StreamRequestError => e
        raise invalid(e.message)
      end

      def configuration(stream)
        delivery = stream.request.delivery
        delivery = delivery.with_endpoint_url(@settings.poll_url(stream.stream_id)) if delivery.poll?
        interval = @settings.min_verification_interval
        StreamConfiguration.of(
          stream.request, stream_id: stream.stream_id, issuer: issuer, audience: @settings.audience_of(stream.receiver),
                          events_supported: @settings.events_supported, events_delivered: stream.events_delivered,
                          delivery: delivery, min_verification_interval: interval.positive? ? interval : nil
        )
      end

      def status_of(stream)
        StreamStatus.new(stream_id: stream.stream_id, status: stream.status, reason: stream.reason)
      end

      def stream_of(receiver, stream_id)
        raise invalid("stream_id is required") unless stream_id.is_a?(String) && !stream_id.empty?

        stream = @stream_store.find(issuer, stream_id)
        # a stream of another receiver is none of this one's: it does not learn that it exists
        return stream unless stream.nil? || stream.receiver != receiver

        raise StreamManagementError.new(404, "not_found", "There is no such stream")
      end

      def existing(stream_id)
        @stream_store.find(issuer, stream_id) or raise KeyError, "There is no stream #{stream_id}"
      end

      # The request with a delivery this transmitter offers and may deliver to.
      def checked(receiver, request)
        delivery = request.delivery || StreamDelivery.poll
        method = delivery.delivery_method
        offered = @settings.delivery_methods
        # the names of the drafts before SSF 1.0 are for receivers of the drafts, which this
        # proof of concept does not speak to
        if method.nil? || !offered.include?(method) || delivery.legacy_method?
          raise invalid("delivery.method must be one of #{offered.map(&:uri).join(", ")}")
        end

        if method.push?
          refusal = @policy.call(delivery.endpoint_url, receiver)
          raise invalid(refusal) unless refusal.nil?
        else
          # the poll endpoint is the transmitter's to say
          delivery = StreamDelivery.new(delivery.method)
        end
        # as sent: the name of an event family is no event type from a peer
        StreamRequest.as_sent(delivery: delivery, events_requested: request.events_requested,
                              description: request.description)
      end

      # The event types a stream would deliver if it were the only one of its receiver: the
      # supported ones among those asked for, all supported ones if none were asked for.
      def wanted(request)
        supported = @settings.events_supported
        (request.events_requested || supported).select { |event| supported.include?(event) }
      end

      # The event types a stream delivers: what it wants, without what another stream of the
      # receiver delivers already.
      def delivered(receiver, request, stream_id = nil)
        others = @stream_store.of_receiver(issuer, receiver).reject { |other| other.stream_id == stream_id }
        wanted(request) - others.flat_map(&:events_delivered)
      end

      def check_one_stream(receiver, request, stream_id = nil)
        others = @stream_store.of_receiver(issuer, receiver).reject { |other| other.stream_id == stream_id }
        return if others.empty?
        return if @settings.stream_per_delivery_method && others.none? { |other| other.push? == request.delivery.push? }

        # SSF 1.0, section 8.1.1.1: 409 if the transmitter does not support multiple streams
        raise StreamManagementError.new(409, "conflict", "The receiver has a stream already")
      end

      def check_supplied(stream, body)
        mismatch = configuration(stream).mismatch_of_transmitter_supplied(body)
        return if mismatch.nil?

        raise invalid("#{mismatch} is supplied by the transmitter and cannot be changed")
      end

      def changed(stream, request)
        receiver = stream.receiver
        request = checked(receiver, request)
        check_one_stream(receiver, request, stream.stream_id)
        # the event types it asks for now and did not ask for before are the ones it takes from
        # the other stream of its receiver
        asked = (request.events_requested || []) - (stream.request.events_requested || [])
        delivered = wanted(request)
        others = @stream_store.of_receiver(issuer, receiver).reject { |other| other.stream_id == stream.stream_id }
        others = others.filter_map do |other|
          delivered -= other.events_delivered - asked
          # and what the other gets: what it asks for and this one does not deliver
          now = wanted(other.request) - delivered
          other.with(events_delivered: now) unless now == other.events_delivered
        end
        changed = stream.with(request: request, events_delivered: delivered)
        @stream_store.save(changed)
        others.each { |other| @stream_store.save(other) }
        if stream.push? != changed.push?
          # what waits was queued for the other way of delivery
          move_waiting(changed)
          @after_commit.call(method(:wake_drainer))
        end
        configuration(changed)
      end

      def delete(stream)
        @stream_store.delete(issuer, stream.stream_id)
        @subjects.delete(issuer, stream.stream_id)
        @outbox.delete_stream(issuer, stream.stream_id)
        # the other stream of the receiver gets the event types it asked for and left to this one
        @stream_store.of_receiver(issuer, stream.receiver).each do |other|
          alone = delivered(stream.receiver, other.request, other.stream_id)
          @stream_store.save(other.with(events_delivered: alone)) unless alone == other.events_delivered
        end
      end

      # The stream with the status, and what waits for it put right (section 8.1.2): a paused
      # stream holds its events and delivers them when it is enabled again, a disabled one keeps
      # nothing for later.
      def apply_status(stream, status, reason)
        was = stream.state
        now = StreamState.from_value(status)
        generation = stream.generation
        # what a publisher queues that read the stream before this is of an earlier generation
        generation += 1 if now.equal?(StreamState::DISABLED) && !was.equal?(StreamState::DISABLED)
        changed = stream.with(status: status, reason: Claims.blank?(reason) ? nil : reason, generation: generation)
        @stream_store.save(changed)
        reconcile(changed, left_disabled: was.equal?(StreamState::DISABLED) && !now.equal?(StreamState::DISABLED))
        @after_commit.call(method(:wake_drainer)) if now.equal?(StreamState::ENABLED)
        changed
      end

      # Puts what waits for a stream as its status says.
      def reconcile(stream, left_disabled: false)
        state = stream.state
        @outbox.of_stream(issuer, stream.stream_id, EntryStatus::PENDING, EntryStatus::HELD).each do |entry|
          next if entry.about_stream

          if state.equal?(StreamState::DISABLED) || left_disabled || entry.generation < stream.generation
            @outbox.remove(entry)
          elsif state.equal?(StreamState::PAUSED) && entry.status.equal?(EntryStatus::PENDING)
            @outbox.save(entry.with(status: EntryStatus::HELD))
          elsif state.equal?(StreamState::ENABLED) && entry.status.equal?(EntryStatus::HELD)
            @outbox.save(entry.with(status: EntryStatus::PENDING, next_attempt_at: nil))
          end
        end
      end

      def subject_of(receiver, body)
        unless @settings.subject_management_enabled
          raise StreamManagementError.new(404, "not_found", "There is no such endpoint")
        end

        stream = stream_of(receiver, body["stream_id"])
        subject = body["subject"]
        unless subject.is_a?(Hash) && subject["format"].is_a?(String)
          raise invalid("subject must be a subject identifier")
        end

        [stream, subject]
      end

      # Whether a stream gets an event about a subject: it is not disabled, delivers the event
      # type, and gets the events of the subject.
      def gets?(stream, event, subject)
        !stream.state.equal?(StreamState::DISABLED) && stream.events_delivered.include?(event.event_type) &&
          wants?(stream, subject)
      end

      # Whether a stream gets the events of a subject: with +default_subjects+ +ALL+ all but the
      # ones its receiver removed, with +NONE+ the ones it added (section 7.1). A registration
      # counts when it is the subject of the event, or one or some of the members of a complex
      # subject (section 8.1.3.1).
      def wants?(stream, subject)
        keys = Transmitting.matching_subjects(subject).map { |matching| Transmitting.subject_key(matching) }
        if @settings.default_subjects == Settings::DEFAULT_SUBJECTS_ALL
          !@subjects.removed?(issuer, stream.stream_id, keys)
        else
          @subjects.added?(issuer, stream.stream_id, keys)
        end
      end

      # The +jti+ of the SET of a stream for an event published under an idempotency key: the
      # SHA-256 of the three, which tells nothing of the key.
      def jti_of(idempotency_key, event_type, stream)
        Digest::SHA256.hexdigest([idempotency_key, EventTypes.resolve(event_type), stream.stream_id].join("\n"))
      end

      # Signs the SET of an event for a stream and queues it; whether the outbox took it.
      def queue(stream, event, subject, jti: nil, txn: nil)
        # the stream updated event goes out whatever the status is
        about_stream = event.is_a?(StreamEvent) && event.updated?
        now = @clock.call
        # SSF 1.0, section 4.1.9: a transmitter should set txn, also on the events about a stream
        claims = EasySsf.new_set(issuer).jti(jti || EasySsf.new_jti).issued_at(now)
                        .audience(*@settings.audience_of(stream.receiver)).subject(subject)
                        .txn(txn || EasySsf.new_jti).event(event.event_type, event.payload).claims
        encoded_set = @signer.sign(claims)
        # a JWS in compact serialization is ASCII: its length is its size in bytes
        if encoded_set.bytesize > @settings.max_set_size
          raise ArgumentError,
                "The SET of the event #{event.event_type} for the stream #{stream.stream_id} is " \
                "#{encoded_set.bytesize} bytes, more than the #{@settings.max_set_size} a SET of this transmitter " \
                "may be (max_set_size)"
        end

        held = stream.state.equal?(StreamState::PAUSED) && !about_stream
        @outbox.add(
          OutboxEntry.new(
            issuer: issuer, stream_id: stream.stream_id, jti: claims["jti"], encoded_set: encoded_set,
            push: stream.push?, queued_at: now, generation: stream.generation, about_stream: about_stream,
            receiver: stream.receiver, event_type: event.event_type,
            status: held ? EntryStatus::HELD : EntryStatus::PENDING
          )
        )
      end
    end
  end
end
