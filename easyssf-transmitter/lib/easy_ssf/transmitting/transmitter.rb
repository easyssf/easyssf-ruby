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
      # After how long the lock of the streams is free again, whatever became of its holder.
      LOCK_LEASE = 30
      # The lock of a process, one for all its transmitters that are given no other.
      LOCAL_LOCK = LocalTransmitterLock.new
      private_constant :LOCK_WAIT, :LOCK_LEASE, :LOCAL_LOCK

      # What makes this transmitter, a Settings.
      attr_reader :settings
      # The outbox, an OutboxStore, for whoever operates the transmitter.
      attr_reader :outbox
      # The streams, a StreamStore.
      attr_reader :stream_store
      # What the transmitter knows of its receivers, a ReceiverRegistrationStore.
      attr_reader :registrations
      # The keys of the transmitter (SigningKeys), to change the key that signs.
      attr_reader :signing_keys

      # +settings+ are the Settings; +signer+ signs the SETs, a Signing::Signer or SigningKeys.
      # The parts, all optional:
      #
      # +http_client+:: the Faraday::Connection SETs are pushed with; a new one with the default
      #                 adapter and no middleware if +nil+. It must not follow redirects.
      # +streams+, +subjects+, +outbox+, +registrations+:: the stores; in memory if +nil+.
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
      # +on_verification+:: is told the Stream a receiver asked a verification for, after the
      #                     event was queued; a callable.
      # +subject_mapper+:: says how a receiver knows a subject, a SubjectMapper; every receiver
      #                    knows a subject as the application does if +nil+.
      # +event_mapper+, +event_filter+, +subject_matcher+:: callables of the application, see
      #                                                     MappingContext.
      # +metrics+:: is told what the transmitter does, a TransmitterMetrics.
      # +observations+:: lets a tracer follow an event, a TransmitterObservations.
      # +lock+:: the lock the streams are changed under, a TransmitterLock; one of this process
      #          if +nil+.
      # +secret_store+:: keeps the header a receiver wants on its pushes, a SecretStore; with
      #                  the stream if +nil+.
      # +authorizer+:: says who may operate the transmitter through #stream_administration and
      #                #outbox_administration, see ALLOW_ALL.
      # +clock+:: tells the time, a callable that returns a Time.
      # +logger+:: where the transmitter logs; a Logger on +$stderr+ at +WARN+ if +nil+.
      def initialize(settings, signer, http_client: nil, streams: nil, subjects: nil, outbox: nil, outbox_settings: nil,
                     pusher: nil, push_endpoint_policy: nil, registrations: nil, after_commit: nil,
                     on_verification: nil, subject_mapper: nil, event_mapper: nil, event_filter: nil,
                     subject_matcher: nil, metrics: nil, observations: nil, lock: nil, secret_store: nil,
                     authorizer: nil, clock: nil, logger: nil)
        @settings = settings
        @signing_keys = signer.is_a?(SigningKeys) ? signer : SigningKeys.new(signer)
        @stream_store = streams || InMemoryStreamStore.new
        @subjects = subjects || InMemorySubjectStore.new
        @outbox = outbox || InMemoryOutbox.new
        @outbox_settings = outbox_settings || OutboxSettings.new
        @pusher = pusher || HttpSetPusher.new(http_client || Faraday.new, timeout: @outbox_settings.push_timeout)
        @policy = push_endpoint_policy || PushEndpointPolicy.standard(settings.insecure_push_endpoint_urls)
        @registrations = registrations || InMemoryReceiverRegistrationStore.new
        @after_commit = after_commit || :call.to_proc
        @on_verification = on_verification
        @subject_mapper = subject_mapper || IdentitySubjectMapper.new
        @event_mapper = event_mapper
        @event_filter = event_filter
        @subject_matcher = subject_matcher
        @metrics = metrics || NoopTransmitterMetrics.new
        @observations = observations || NoopTransmitterObservations.new
        @lock = lock || LOCAL_LOCK
        @lock_wait = LOCK_WAIT
        @secrets = secret_store || PlainSecretStore.new
        @authorizer = authorizer
        @clock = clock || -> { Time.now.utc }
        @logger = logger || Logger.new($stderr, level: Logger::WARN)
        # what this drainer claims the SETs it pushes with
        @node = SecureRandom.hex(16)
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

      # The transmitter metadata of the legacy profile, +nil+ for a transmitter that does not
      # speak it.
      def sse_metadata
        @settings.sse_metadata
      end

      # The JWK Set with the public key the SETs are signed with, and the keys that are published
      # besides.
      def jwks
        @signing_keys.jwk_set
      end

      # The outbox as whoever operates the transmitter sees it (an OutboxAdministration): what
      # waits, what was given up, and the means to queue it anew or to remove it.
      def outbox_administration
        OutboxAdministration.new(@outbox, issuer, requeued: method(:wake_drainer), clock: @clock,
                                                  authorizer: @authorizer)
      end

      # The streams as whoever operates the transmitter sees them (a StreamAdministration): all
      # of them, and the means to pause, disable, enable, delete and verify one.
      def stream_administration
        StreamAdministration.new(self, authorizer: @authorizer)
      end

      # The registration of a receiver of this transmitter, +nil+ if it is not registered.
      def receiver_registration(receiver)
        @registrations.find(issuer, receiver)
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
          @metrics.transmitter_started(issuer, @outbox)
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
        return nil if run.nil?

        run.thread&.join
        @metrics.transmitter_stopped(issuer)
        nil
      end

      # Acts on the streams whose receiver stayed away for the inactivity timeout: pauses,
      # disables or deletes them, as <tt>Settings#inactivity_action</tt> says, and tells the
      # receiver of a paused or disabled stream with a stream updated event. A stream that is
      # paused or disabled already is left as it is. Returns their identifiers.
      def expire_inactive_streams
        now = @clock.call
        action = @settings.inactivity_action
        @stream_store.all(issuer).filter_map do |stream|
          timeout = inactivity_timeout(stream.receiver)
          next if timeout.nil? || now - (stream.last_activity_at || stream.created_at) < timeout
          next unless expired?(stream, action)

          @logger.info { "The stream #{stream.stream_id} of #{stream.receiver} was inactive: #{action}" }
          stream.stream_id
        end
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
          registration = receiver_registration(receiver)
          status = registration&.default_stream_status || StreamState::ENABLED
          now = @clock.call
          stream_id = SecureRandom.urlsafe_base64(16)
          events_delivered = delivered(receiver, request)
          # the stream is kept with what stands for the header of its pushes
          secret_of = SecretContext.new(issuer: issuer, receiver: receiver, stream_id: stream_id)
          request, reference = put_away(secret_of, request)
          stream = Stream.new(
            issuer: issuer, stream_id: stream_id, receiver: receiver, request: request,
            events_delivered: events_delivered, created_at: now, status: status,
            last_activity_at: inactivity_timeout(receiver).nil? ? nil : now
          )
          begin
            @stream_store.save(stream)
          rescue StandardError
            # no stream, no secret
            forget(secret_of, reference)
            raise
          end
          verify_after_creation(stream, registration, now)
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
          changed(stream, stream.request.merge(changes), !changes.delivery.nil?)
        end
      end

      # Replaces what the receiver asked of a stream (+PUT+, section 8.1.1.4).
      def replace_stream(receiver, body)
        changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          check_supplied(stream, body)
          changed(stream, parse(body), true)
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
        stream = changing_streams do
          stream = stream_of(receiver, body["stream_id"])
          state = body["state"]
          raise invalid("state must be a string") unless state.nil? || state.is_a?(String)
          next nil if stream.state.equal?(StreamState::DISABLED) && !verifies_regardless?(receiver)

          now = @clock.call
          interval = min_verification_interval(receiver)
          last = stream.last_verification_at
          if interval.positive? && !last.nil? && now - last < interval
            @metrics.verification_refused(issuer, receiver)
            raise StreamManagementError.new(
              429, "too_many_requests", "A verification was asked for less than min_verification_interval ago",
              retry_after: interval - (now - last)
            )
          end
          stream = stream.with(last_verification_at: now)
          @stream_store.save(stream)
          queue_verification(stream, state)
          @after_commit.call(method(:wake_drainer))
          stream
        end
        # not under the lock: what is told may change a stream itself
        @on_verification&.call(stream) unless stream.nil?
        nil
      end

      # Queues a verification event nobody asked for, which has no +state+ (section 8.1.4) and
      # does not count for the interval.
      #
      # Raises KeyError if there is no such stream.
      def verify_stream(stream_id)
        stream = existing(stream_id)
        return if stream.state.equal?(StreamState::DISABLED) && !verifies_regardless?(stream.receiver)

        queue_verification(stream, nil)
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

        publication = nil
        @observations.publish(issuer, event.event_type) do
          txn = EasySsf.new_jti if Claims.blank?(txn)
          queued = []
          duplicates = []
          @stream_store.all(issuer).each do |stream|
            case publish_to(stream, event, subject, idempotency_key, txn)
            in [:queued, jti] then queued << [stream.stream_id, jti]
            in [:duplicate, _] then duplicates << stream.stream_id
            in [:suppressed, reason] then @metrics.event_suppressed(issuer, stream.receiver, reason)
            end
          end
          unless queued.empty?
            @mutex.synchronize { @uncommitted.merge(queued) }
            @after_commit.call(lambda do
              @mutex.synchronize { @uncommitted.subtract(queued) }
              wake_drainer
            end)
          end
          publication = Publication.new(txn: txn, queued: queued, duplicates: duplicates)
        end
        publication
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
            expire_inactive_streams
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

      # Holds the lock the streams of this transmitter are changed under, among the nodes of the
      # application. A change that does not get it in time is refused with 409: the receiver
      # tries again.
      def changing_streams
        name = Transmitting.streams_lock_name(issuer)
        holder = SecureRandom.hex(16)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @lock_wait
        until @lock.try_acquire(name, holder, LOCK_LEASE)
          if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
            raise StreamManagementError.new(409, "conflict",
                                            "The streams of the transmitter are being changed, try again")
          end
          sleep(0.02)
        end
        begin
          yield
        ensure
          @lock.release(name, holder)
        end
      end

      # -- what holds for one receiver ------------------------------------------------------------

      def events_supported(receiver)
        events = receiver_registration(receiver)&.events
        events.nil? ? @settings.events_supported : @settings.events_supported & events
      end

      def audience(receiver)
        receiver_registration(receiver)&.audience || @settings.audience_of(receiver)
      end

      def min_verification_interval(receiver)
        receiver_registration(receiver)&.min_verification_interval || @settings.min_verification_interval
      end

      def inactivity_timeout(receiver)
        timeout = receiver_registration(receiver)&.inactivity_timeout || @settings.inactivity_timeout
        !timeout.nil? && timeout.positive? ? timeout : nil
      end

      def verifies_regardless?(receiver)
        receiver_registration(receiver)&.verification_regardless_of_status == true
      end

      # The profile a receiver is spoken to in: the one of its registration if the transmitter
      # speaks it. The registration of a receiver may say the drafts where the transmitter does
      # not speak them, one that is kept in a store and outlives a change of the settings for
      # instance; a transmitter of SSF 1.0 alone sends no SET without +sub_id+, whatever the
      # registration says.
      def profile_of(registration)
        profile = registration&.profile
        @settings.profiles.include?(profile) ? profile : Profile::SSF_1_0
      end

      # What becomes of the stream of a receiver that went quiet; whether anything did.
      def expired?(stream, action)
        if action == Settings::INACTIVITY_DELETE
          changing_streams { delete(stream) }
        elsif stream.state.equal?(StreamState::ENABLED) ||
              (action == Settings::INACTIVITY_DISABLE && stream.state.equal?(StreamState::PAUSED))
          state = action == Settings::INACTIVITY_DISABLE ? StreamState::DISABLED : StreamState::PAUSED
          set_status(stream.stream_id, state, reason: "The receiver was inactive")
        else
          return false
        end
        true
      end

      def parse(body)
        StreamRequest.parse(body)
      rescue StreamRequestError => e
        raise invalid(e.message)
      end

      def configuration(stream)
        delivery = stream.request.delivery
        delivery = delivery.with_endpoint_url(@settings.poll_url(stream.stream_id)) if delivery.poll?
        interval = min_verification_interval(stream.receiver)
        StreamConfiguration.of(
          stream.request, stream_id: stream.stream_id, issuer: issuer, audience: audience(stream.receiver),
                          events_supported: events_supported(stream.receiver),
                          events_delivered: stream.events_delivered, delivery: delivery,
                          min_verification_interval: interval.positive? ? interval : nil,
                          inactivity_timeout: inactivity_timeout(stream.receiver)
        )
      end

      def status_of(stream)
        StreamStatus.new(stream_id: stream.stream_id, status: stream.status, reason: stream.reason)
      end

      def stream_of(receiver, stream_id)
        raise invalid("stream_id is required") unless stream_id.is_a?(String) && !stream_id.empty?

        stream = @stream_store.find(issuer, stream_id)
        # a stream of another receiver is none of this one's: it does not learn that it exists
        return seen(stream) unless stream.nil? || stream.receiver != receiver

        raise StreamManagementError.new(404, "not_found", "There is no such stream")
      end

      # Notes that the receiver of a stream was there, where the transmitter has an inactivity
      # timeout: at most once in a tenth of it, so that a receiver that polls every second does
      # not make the store write every second.
      def seen(stream)
        timeout = inactivity_timeout(stream.receiver)
        return stream if timeout.nil?

        now = @clock.call
        return stream if !stream.last_activity_at.nil? && now - stream.last_activity_at < timeout / 10.0

        stream.with(last_activity_at: now).tap { |noted| @stream_store.save(noted) }
      end

      def existing(stream_id)
        @stream_store.find(issuer, stream_id) or raise KeyError, "There is no stream #{stream_id}"
      end

      # The request with a delivery this transmitter offers and may deliver to.
      def checked(receiver, request)
        delivery = request.delivery || StreamDelivery.poll
        method = delivery.delivery_method
        registration = receiver_registration(receiver)
        offered = @settings.delivery_methods
        offered &= registration.delivery_methods unless registration&.delivery_methods.nil?
        if method.nil? || !offered.include?(method)
          raise invalid("delivery.method #{Unicode.storable(delivery.method)[0, 200]} is not supported")
        end
        # the names of the drafts, for receivers of the drafts
        if delivery.legacy_method? && !profile_of(registration).equal?(Profile::SSE_CAEP)
          raise invalid("delivery.method must be one of #{offered.map(&:uri).join(", ")}")
        end

        if method.push?
          refusal = push_refusal(delivery.endpoint_url, receiver)
          raise invalid(refusal) unless refusal.nil?
        else
          # the poll endpoint is the transmitter's to say; the name the receiver used for the
          # method is the name it gets back
          delivery = StreamDelivery.new(delivery.method)
        end
        # as sent: the name of an event family is no event type from a peer
        StreamRequest.as_sent(delivery: delivery, events_requested: request.events_requested,
                              description: request.description)
      end

      # Why the transmitter does not push to the URL, +nil+ if it does: the policy, and the
      # patterns of the registration of the receiver if it has any.
      def push_refusal(endpoint_url, receiver)
        refusal = @policy.call(endpoint_url, receiver)
        return refusal unless refusal.nil?

        registration = receiver_registration(receiver)
        return nil if registration.nil? || registration.may_be_pushed_to?(endpoint_url)

        "delivery.endpoint_url is not one this receiver may be pushed to"
      end

      # A stream gets a verification event when it was created where the settings or the
      # registration of its receiver say so: nobody asked for it, so it has no state and does
      # not count for the interval. A pushed stream gets it after a moment, so that it does not
      # arrive before the answer that tells the receiver its stream.
      def verify_after_creation(stream, registration, now)
        verify = registration&.verify_stream_after_creation
        verify = @settings.verify_stream_after_creation if verify.nil?
        return unless verify
        return if stream.state.equal?(StreamState::DISABLED) && !verifies_regardless?(stream.receiver)

        delay = stream.push? ? @settings.verify_stream_after_creation_delay : 0
        queue_verification(stream, nil, not_before: delay.positive? ? now + delay : nil)
        @after_commit.call(method(:wake_drainer))
      end

      def queue_verification(stream, state, not_before: nil)
        queue(stream, StreamEvent.verification(state), Subjects.opaque(stream.stream_id),
              regardless: verifies_regardless?(stream.receiver), not_before: not_before)
        @metrics.verification_requested(issuer, stream.receiver)
      end

      # The request with what stands for the header of its pushes in the place of the header,
      # and that reference; the request as it is and +nil+ if it names no header.
      def put_away(context, request)
        delivery = request.delivery
        header = delivery&.authorization_header
        return [request, nil] if header.nil?

        reference = @secrets.store(context, header)
        unless reference.is_a?(String) && !reference.empty?
          raise ArgumentError, "a secret store must return a reference that is not empty"
        end

        kept = StreamRequest.as_sent(delivery: delivery.with_authorization_header(reference),
                                     events_requested: request.events_requested, description: request.description)
        [kept, reference]
      end

      # Has a secret removed that no stream needs any more. That it could not be removed changes
      # nothing for the stream.
      def forget(context, reference)
        return if reference.nil?

        @secrets.delete(context, reference)
      rescue StandardError => e
        @logger.warn do
          "Could not remove the secret of stream #{context.stream_id} of receiver #{context.receiver}: " \
            "#{Uris.type_name(e)}"
        end
      end

      # The event types a stream would deliver if it were the only one of its receiver: the
      # supported ones among those asked for, all supported ones if none were asked for.
      def wanted(receiver, request)
        supported = events_supported(receiver)
        (request.events_requested || supported).select { |event| supported.include?(event) }
      end

      # The event types a stream delivers: what it wants, without what another stream of the
      # receiver delivers already.
      def delivered(receiver, request, stream_id = nil)
        others = @stream_store.of_receiver(issuer, receiver).reject { |other| other.stream_id == stream_id }
        wanted(receiver, request) - others.flat_map(&:events_delivered)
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

      def changed(stream, request, delivery_named)
        receiver = stream.receiver
        request = checked(receiver, request)
        check_one_stream(receiver, request, stream.stream_id)
        secret_of = SecretContext.new(issuer: issuer, receiver: receiver, stream_id: stream.stream_id)
        # a delivery the request names brings its header, or none; one that is kept is kept with
        # what stands for its header
        replaced = reference = nil
        if delivery_named
          replaced = stream.request.delivery&.authorization_header
          request, reference = put_away(secret_of, request)
        end
        begin
          changed, others = with_the_event_types_shared(stream, request)
          @stream_store.save(changed)
        rescue StandardError
          # the stream stays as it was, with the secret it had
          forget(secret_of, reference) unless reference == replaced
          raise
        end
        others.each do |other|
          @stream_store.save(other)
          @logger.info do
            "Stream #{other.stream_id} of receiver #{receiver} delivers #{other.events_delivered.length} event " \
              "type(s) now, after its other stream was changed"
          end
        end
        forget(secret_of, replaced) unless replaced == reference
        if stream.push? != changed.push?
          # what waits was queued for the other way of delivery
          move_waiting(changed)
          @after_commit.call(method(:wake_drainer))
        end
        configuration(changed)
      end

      # The stream with the request, and the other streams of its receiver that deliver other
      # event types now.
      def with_the_event_types_shared(stream, request)
        receiver = stream.receiver
        # the event types it asks for now and did not ask for before are the ones it takes from
        # the other stream of its receiver
        asked = (request.events_requested || []) - (stream.request.events_requested || [])
        delivered = wanted(receiver, request)
        others = @stream_store.of_receiver(issuer, receiver).reject { |other| other.stream_id == stream.stream_id }
        others = others.filter_map do |other|
          delivered -= other.events_delivered - asked
          # and what the other gets: what it asks for and this one does not deliver
          now = wanted(receiver, other.request) - delivered
          other.with(events_delivered: now) unless now == other.events_delivered
        end
        [stream.with(request: request, events_delivered: delivered), others]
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
        forget(SecretContext.new(issuer: issuer, receiver: stream.receiver, stream_id: stream.stream_id),
               stream.request.delivery&.authorization_header)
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

        # the subject the application publishes events about, for the one the receiver names: the
        # streams are asked with that one when an event comes
        context = MappingContext.new(stream, nil, nil, receiver_registration(stream.receiver), @subject_mapper)
        own = @subject_mapper.from_receiver(context, subject)
        # a subject the receiver has no business with is not found (section 8.1.3.2)
        raise StreamManagementError.new(404, "not_found", "There is no such subject") if own.nil? || own.empty?

        [stream, own]
      end

      # Why a stream does not get an event about a subject, a SuppressReason; +nil+ if it does.
      def suppressed(stream, event, subject)
        return SuppressReason::STREAM_DISABLED if stream.state.equal?(StreamState::DISABLED)
        return SuppressReason::EVENT_NOT_REQUESTED unless stream.events_delivered.include?(event.event_type)
        return SuppressReason::SUBJECT unless wants?(stream, subject)
        return SuppressReason::FILTER unless @event_filter.nil? || @event_filter.call(stream, event.event_type, subject)

        nil
      end

      # Queues the SET of an event for one stream: <tt>[:queued, jti]</tt>,
      # <tt>[:duplicate, nil]</tt> for a stream that has the SET already, or
      # <tt>[:suppressed, reason]</tt>.
      def publish_to(stream, event, subject, idempotency_key, txn)
        reason = suppressed(stream, event, subject)
        return [:suppressed, reason] unless reason.nil?

        context = MappingContext.new(stream, event.event_type, subject, receiver_registration(stream.receiver),
                                     @subject_mapper)
        # the subject as this receiver knows it
        subject_id = @subject_mapper.to_receiver(context, subject)
        return [:suppressed, SuppressReason::SUBJECT] if subject_id.nil? || subject_id.empty?

        # and what the event says besides, as this receiver gets it
        payload = @event_mapper.nil? ? event.payload : @event_mapper.call(context, event.payload)
        return [:suppressed, SuppressReason::FILTER] if payload.nil?

        jti = Claims.blank?(idempotency_key) ? EasySsf.new_jti : jti_of(idempotency_key, event.event_type, stream)
        # the SET it was the first time: nothing to sign, and no second event
        duplicate = !Claims.blank?(idempotency_key) && @outbox.has?(issuer, stream.stream_id, jti)
        if duplicate || !queue(stream, event, subject_id, jti: jti, txn: txn, payload: payload)
          @metrics.event_suppressed(issuer, stream.receiver, SuppressReason::DUPLICATE) if duplicate
          return [:duplicate, nil]
        end
        [:queued, jti]
      end

      # Whether a stream gets the events of a subject: with +default_subjects+ +ALL+ all but the
      # ones its receiver removed, with +NONE+ the ones it added (section 7.1). A registration
      # counts when it is the subject of the event, one or some of the members of a complex
      # subject (section 8.1.3.1), or what the subject matcher of the application says stands for
      # the subject.
      def wants?(stream, subject)
        matching = Transmitting.matching_subjects(subject)
        matching += Array(@subject_matcher.call(subject)) unless @subject_matcher.nil?
        keys = matching.map { |named| Transmitting.subject_key(named) }.uniq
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
      def queue(stream, event, subject, jti: nil, txn: nil, regardless: false, not_before: nil, payload: nil)
        # the stream updated event goes out whatever the status is, and so does a verification
        # event where the registration of the receiver says so
        about_stream = regardless || (event.is_a?(StreamEvent) && event.updated?)
        now = @clock.call
        claims = claims_of(stream, event, subject, payload || event.payload, jti: jti, txn: txn, now: now)
        encoded_set = @signing_keys.sign(claims)
        # a JWS in compact serialization is ASCII: its length is its size in bytes
        if encoded_set.bytesize > @settings.max_set_size
          @metrics.event_suppressed(issuer, stream.receiver, SuppressReason::TOO_LARGE)
          raise ArgumentError,
                "The SET of the event #{event.event_type} for the stream #{stream.stream_id} is " \
                "#{encoded_set.bytesize} bytes, more than the #{@settings.max_set_size} a SET of this transmitter " \
                "may be (max_set_size)"
        end

        held = stream.state.equal?(StreamState::PAUSED) && !about_stream
        observed = QueuedSet.new(issuer: issuer, receiver: stream.receiver, stream_id: stream.stream_id,
                                 jti: claims["jti"], event_type: event.event_type)
        # a tracer hands over what it wants kept with the SET, to link its push to this moment
        taken = false
        @observations.queued(observed) do |carried|
          taken = @outbox.add(
            OutboxEntry.new(
              issuer: issuer, stream_id: stream.stream_id, jti: claims["jti"], encoded_set: encoded_set,
              push: stream.push?, queued_at: now, generation: stream.generation, about_stream: about_stream,
              receiver: stream.receiver, event_type: event.event_type, next_attempt_at: not_before,
              status: held ? EntryStatus::HELD : EntryStatus::PENDING, trace: Internal.trace_of(carried)
            )
          )
        end
        if taken
          @metrics.event_queued(issuer, stream.receiver, stream.push? ? "push" : "poll", event.event_type)
        else
          # published at the same moment under the same key: the stream has the SET
          @metrics.event_suppressed(issuer, stream.receiver, SuppressReason::DUPLICATE)
        end
        taken
      end

      # The claims of the SET of an event for a stream, in the shape its receiver reads.
      def claims_of(stream, event, subject, payload, jti:, txn:, now:)
        builder = EasySsf.new_set(issuer).jti(jti || EasySsf.new_jti).issued_at(now)
                         .audience(*audience(stream.receiver))
        if profile_of(receiver_registration(stream.receiver)).equal?(Profile::SSE_CAEP)
          # the SET of the drafts before SSF 1.0: no sub_id and no txn, and the subject in the
          # event
          payload = payload.merge("subject" => Internal.sse_subject(subject))
        else
          # SSF 1.0, section 4.1.9: a transmitter should set txn, also on the events about a
          # stream
          builder.subject(subject).txn(txn || EasySsf.new_jti)
        end
        builder.event(event.event_type, payload).claims
      end
    end
  end

  # Private helpers of the transmitter, not API.
  module Internal
    # What a tracer handed over, as names and values that are Strings.
    def self.trace_of(carried)
      (carried || {}).select { |name, value| name.is_a?(String) && value.is_a?(String) }
    end

    # The subject of an event of the legacy profile: the members of a complex subject side by
    # side, and a simple subject as the +user+.
    def self.sse_subject(subject)
      subject["format"] == Format::COMPLEX ? subject.except("format") : { "user" => subject }
    end
  end
end
