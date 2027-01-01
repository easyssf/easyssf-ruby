# frozen_string_literal: true

require "openssl"

module EasySsf
  # The longest delay between two attempts to register the stream, in seconds.
  MAX_STREAM_RETRY_DELAY = 30

  # Makes the stream of this receiver known after #start, without holding the startup of the
  # application up: the transmitter is called on a thread of the registrar and retried until it
  # answers.
  #
  # Either looks up a stream that was created at the transmitter by its identifier
  # (StreamRegistrar.for_existing_stream), or manages the stream itself
  # (StreamRegistrar.for_managed_stream): it reuses the stream the receiver already has at the
  # transmitter, brings it in line with the desired configuration, or creates it.
  #
  # Listeners (#add_listener) learn when the stream is registered; Transmitter#start uses that to
  # have the poller fetch right away instead of an interval later. Use the constructors.
  #
  # Safe for concurrent use. #stop does not kill the thread: it wakes it from the wait between
  # two attempts and from the backoff of a call that is being tried again, and waits for it. A
  # call to the transmitter that is under way is not interrupted, it ends with its timeout at the
  # latest.
  class StreamRegistrar
    DEFAULT_RETRY_DELAY = 1
    private_constant :DEFAULT_RETRY_DELAY

    # One background registration: its thread and whether #stop ended it.
    Run = Struct.new(:thread, :stopped)
    private_constant :Run

    # Where the registered stream is made known, a ReceiverStream.
    attr_reader :stream
    # Deletes a stream this receiver manages at the transmitter when it stops.
    attr_accessor :delete_on_shutdown
    # The delay before the first retry, in seconds, doubled up to MAX_STREAM_RETRY_DELAY; one
    # second if +nil+.
    attr_accessor :initial_retry_delay
    # Where the registrar logs; EasySsf.logger if +nil+.
    attr_writer :logger

    class << self
      # A registrar that looks up the stream with the given identifier and makes it known through
      # +stream+ (a ReceiverStream); +client+ is the StreamClient.
      def for_existing_stream(client, stream, stream_id, initial_retry_delay: nil, logger: nil)
        new(client, stream, existing_id: stream_id, initial_retry_delay: initial_retry_delay, logger: logger)
      end

      # A registrar that discovers, updates or creates the stream the receiver wants (+desired+,
      # see StreamRequest.push and StreamRequest.poll) and makes it known through +stream+ (a
      # ReceiverStream); +client+ is the StreamClient. A stream of the transmitter with the same
      # delivery is used as it is if it satisfies the request (StreamConfiguration#satisfies?)
      # and updated otherwise.
      #
      # A StreamConfiguration is taken as until 0.9.0: all its members are sent as they are when
      # the stream is created, and its delivery, events and description when it is updated. That
      # is deprecated and removed in 0.11.0.
      #
      # Raises ArgumentError if the request names no delivery.
      def for_managed_stream(client, stream, desired, delete_on_shutdown: false, initial_retry_delay: nil,
                             logger: nil)
        if desired.is_a?(StreamConfiguration)
          warn "for_managed_stream with a StreamConfiguration is deprecated and removed in 0.11.0, use a " \
               "StreamRequest", category: :deprecated, uplevel: 1
        end
        new(client, stream, desired: desired, delete_on_shutdown: delete_on_shutdown,
                            initial_retry_delay: initial_retry_delay, logger: logger)
      end
    end

    # +client+ is the StreamClient, +stream+ the ReceiverStream the stream is made known through;
    # +existing_id+ the identifier of the stream to look up, or +desired+ the StreamRequest of
    # the stream to manage. See the constructors.
    #
    # Raises ArgumentError if +desired+ names no delivery.
    def initialize(client, stream, existing_id: nil, desired: nil, delete_on_shutdown: false,
                   initial_retry_delay: nil, logger: nil)
      @client = client
      @stream = stream
      @existing_id = existing_id
      # a configuration is what the caller asked for until 0.9.0: its members are sent as they
      # are, and the request read from it says whether a stream is the one asked for
      @created_from = desired.is_a?(StreamConfiguration) ? desired : nil
      @desired = desired.is_a?(StreamConfiguration) ? desired.request : desired
      raise ArgumentError, "the stream a receiver manages needs a delivery" if !@desired.nil? && @desired.delivery.nil?

      @delete_on_shutdown = delete_on_shutdown
      @initial_retry_delay = initial_retry_delay
      @logger = logger
      # guards the state, the listeners and the run; never held across a call to the transmitter
      # or a listener
      @mutex = Mutex.new
      # wakes the thread from its waits when stop ends the run
      @wake = ConditionVariable.new
      # start and stop exclude each other, so that a registration started while stop deletes the
      # stream does not find and adopt the stream being deleted
      @lifecycle = Mutex.new
      @state = StreamRegistrarState::NOT_STARTED
      @last_error = nil
      @listeners = []
      @run = nil
      # whether a stream was published since the last stop: the receiver keeps the stream after
      # stop, and stop deletes only one it has not deleted before
      @published = false
    end

    # Where the registrar logs.
    def logger
      @logger || EasySsf.logger
    end

    # The stream as the transmitter last returned it (a StreamConfiguration), +nil+ before
    # registration.
    def current
      @stream.configuration
    end

    # Whether the registrar manages the stream (as opposed to looking an existing one up).
    def manages_stream?
      !@desired.nil?
    end

    # Where the registration stands, a StreamRegistrarState.
    def state
      @mutex.synchronize { @state }
    end

    # Why the last attempt to look up or register the stream failed, +nil+ if it succeeded or
    # none was made yet.
    def last_error
      @mutex.synchronize { @last_error }
    end

    # Whether the background registration runs.
    def running?
      @mutex.synchronize { !@run.nil? }
    end

    # Adds a listener, a callable that is given the StreamConfiguration whenever #register
    # succeeded, on the thread that registered the stream.
    def add_listener(listener = nil, &block)
      listener ||= block
      raise ArgumentError, "a listener responds to call, #{listener.class.name} does not" unless
        listener.respond_to?(:call)

      @mutex.synchronize { @listeners << listener }
      nil
    end

    # Starts looking up or registering the stream on a thread of the registrar; returns at once.
    # #stop ends the retries. Calling it again while running has no effect; once the thread
    # ended, #start starts another. While #stop is under way, it waits for it to finish, so that
    # a stream being deleted is not adopted.
    def start
      @lifecycle.synchronize do
        @mutex.synchronize do
          next unless @run.nil?

          @state = StreamRegistrarState::REGISTERING
          run = @run = Run.new(nil, false)
          run.thread = Thread.new { register_in_background(run) }
          run.thread.name = "easyssf-stream-registrar"
          run.thread.report_on_exception = false
        end
      end
      nil
    end

    # Stops the background registration and waits for its thread, and, if #delete_on_shutdown
    # says so, deletes a stream the receiver manages: the one published since the last #stop, not
    # again one a previous #stop deleted. A registration in flight publishes nothing; a stream it
    # created meanwhile is deleted again if #delete_on_shutdown says so.
    def stop
      @lifecycle.synchronize do
        run = published = nil
        # a publication in progress completes first, under the mutex, so that the stream it
        # publishes is the one deleted below; none follows, the run is stopped
        @mutex.synchronize do
          run = @run
          @run = nil
          run.stopped = true unless run.nil?
          @wake.broadcast
          published = @published
          @published = false
        end
        # a listener that stops the registrar is on the thread itself
        run.thread.join unless run.nil? || run.thread.equal?(Thread.current)
        stream_id = @stream.stream_id
        if @delete_on_shutdown && manages_stream? && published && !Claims.blank?(stream_id)
          begin
            @client.delete_stream(stream_id)
            logger.info { "Deleted SSF stream stream=#{stream_id}" }
          rescue StandardError => e
            logger.warn { "Could not delete SSF stream stream=#{stream_id} error=#{Uris.reason_of(e)}" }
          end
        end
      end
      nil
    end

    # Looks up or registers the stream once, on the caller's thread, and makes it known. Returns
    # the StreamConfiguration.
    #
    # Raises StreamError if the transmitter could not be called or answered with an error, and
    # IssuerMismatchError if the stream has another issuer than the transmitter; a stream created
    # on the way is deleted again, an existing one is left alone.
    def register
      register_once(@client, nil)
    end

    def inspect
      "#<#{self.class.name} state=#{state} stream=#{@stream.stream_id.inspect}>"
    end

    private

    # The body of the thread.
    def register_in_background(run)
      register_with_retries(run)
    rescue StandardError => e
      logger.error { "The registration of the SSF stream ended with an error error=#{Uris.reason_of(e)}" }
    ensure
      # the thread clears its own run when it ends, so that running? tells the truth and start
      # works again; not when stop took the run already
      @mutex.synchronize { @run = nil if @run.equal?(run) }
    end

    def register_with_retries(run)
      delay = @initial_retry_delay
      delay = DEFAULT_RETRY_DELAY if delay.nil? || !delay.positive?
      loop do
        # the backoff of a call that is tried again ends with stop, and with it the retries
        client = @client.with_sleep(->(seconds) { wait(run, seconds) })
        begin
          register_once(client, run)
          return
        rescue IssuerMismatchError => e
          # trying again would only find or create the same stream
          logger.error { "Not using the SSF stream error=#{e.message}" } if
            record(run, StreamRegistrarState::FAILED, e.message) # the words of easyssf
          return
        rescue StandardError => e
          # a registration that stop ended reports no error of its own
          # the words of easyssf, the type of anything else
          reason = Uris.reason_of(e)
          return unless record(run, StreamRegistrarState::REGISTERING, reason)

          logger.warn { "Could not set up the SSF stream, trying again retry_in=#{delay} error=#{reason}" }
        end
        return unless wait(run, delay)

        delay = [delay * 2, MAX_STREAM_RETRY_DELAY].min
      end
    end

    # Waits for the given seconds, or until stop ends the run; whether the time passed, +false+
    # if the run was stopped. The sleeper of the calls of the run, see EasySsf.retrying.
    def wait(run, seconds)
      deadline = Internal.monotonic + seconds
      @mutex.synchronize do
        until run.stopped
          remaining = deadline - Internal.monotonic
          break unless remaining.positive?

          @wake.wait(@mutex, remaining)
        end
        !run.stopped
      end
    end

    # Sets the state and the last error of a run that was not stopped; whether it was set.
    def record(run, state, last_error)
      @mutex.synchronize do
        next false if run.stopped

        @state = state
        @last_error = last_error
        true
      end
    end

    # Looks up or registers the stream through +client+ and publishes it, unless +run+, the
    # background registration it belongs to (+nil+ on the caller's thread), was stopped
    # meanwhile: +nil+ then.
    def register_once(client, run)
      created = false
      if @desired.nil?
        stream = client.stream(@existing_id)
        action = "Using"
      else
        stream, action, created = register_managed(client, @desired)
      end
      # the configuration and the state are published under the mutex stop ends the run under, so
      # that a stopped registration cannot slip in after stop decided what to delete
      listeners = @mutex.synchronize do
        next nil if run&.stopped

        @stream.configuration = stream
        @published = true
        @state = StreamRegistrarState::REGISTERED
        @last_error = nil
        @listeners.dup
      end
      if listeners.nil?
        # the call was not interrupted and created the stream; nobody would delete it later
        delete_quietly(@client, stream.stream_id) if created && @delete_on_shutdown
        return nil
      end
      # without the delivery endpoint: the one of a polled stream is the transmitter's and may
      # hold a token
      logger.info do
        "#{action} SSF stream stream=#{stream.stream_id} delivery=#{stream.delivery_method_uri} " \
          "events=#{stream.events_delivered.map { |event| EventTypes.alias_of(event) }.inspect} " \
          "audience=#{stream.audience.inspect}"
      end
      listeners.each { |listener| listener.call(stream) }
      stream
    end

    # The stream, what was done about it, and whether it was created.
    def register_managed(client, desired)
      delivery = desired.delivery # checked when the registrar was made
      streams = client.streams
      streams.each do |existing|
        next unless delivery.same_target_as?(existing.delivery)
        return [existing, "Using existing", false] if existing.satisfies?(desired)

        return [update(client, existing.stream_id, desired), "Updated", false]
      end
      begin
        [create(client, desired), "Created", true]
      rescue IssuerMismatchError => e
        # the stream was created but must not be used, and trying again would only create
        # another one
        delete_quietly(client, e.stream.stream_id)
        raise
      rescue StreamError => e
        # the transmitter allows a single stream per receiver and it is configured differently
        raise unless e.status == 409 && streams.size == 1

        [update(client, streams[0].stream_id, desired), "Updated", false]
      end
    end

    def create(client, desired)
      return client.create_stream(desired) if @created_from.nil?

      # the caller was told when it gave the configuration
      Internal.without_deprecations { client.create_stream(@created_from) }
    end

    def update(client, stream_id, desired)
      return client.update_stream(stream_id, desired) if @created_from.nil?

      # as until 0.9.0: the delivery with all its members, also ones this library does not know,
      # the events and the description
      Internal.without_deprecations { client.update_stream(stream_id, EasySsf.changes_for(@created_from)) }
    end

    def delete_quietly(client, stream_id)
      return if Claims.blank?(stream_id)

      client.delete_stream(stream_id)
    rescue StandardError => e
      logger.warn { "Could not delete SSF stream stream=#{stream_id} error=#{Uris.reason_of(e)}" }
    end
  end

  class << self
    # Whether the stream requests the events the desired configuration requests, aliases resolved.
    # Superseded by StreamConfiguration#satisfies?, like the other +has_desired_...+ functions
    # and changes_for, which compare two configurations as until 0.9.0.
    def has_desired_events?(stream, desired)
      have = stream.events_requested.map { |event| EventTypes.resolve(event) }
      want = desired.events_requested.map { |event| EventTypes.resolve(event) }
      have.uniq.sort == want.uniq.sort
    end

    # Whether the stream is delivered as the desired configuration says: the same method and, for
    # push, the same endpoint.
    def has_desired_delivery?(stream, desired)
      return false if stream.delivery_method_uri != desired.delivery_method_uri
      return true if stream.delivery_method_uri == POLL_URI

      stream.delivery_endpoint_url == desired.delivery_endpoint_url
    end

    # Whether the transmitter is known to send the +Authorization+ header the receiver expects
    # with a push (SSF 1.0, section 8.1.1, +authorization_header+ of the delivery). A transmitter
    # that does not return the header, as it is a secret, leaves that open: the delivery is sent
    # again then, a header that was changed since the stream was created would otherwise never
    # reach the transmitter and every push would be answered with 401.
    def has_desired_authorization_header?(stream, desired)
      want = Internal.delivery_authorization_header(desired)
      return true if want.nil?

      # a secret: compared without saying how much of it is the same by the time it takes, and
      # on digests, as the lengths may differ
      sent = Internal.delivery_authorization_header(stream)
      sent.is_a?(String) &&
        OpenSSL.secure_compare(OpenSSL::Digest::SHA256.digest(want), OpenSSL::Digest::SHA256.digest(sent))
    end

    # The members of a stream to update so that it matches the desired configuration (a Hash):
    # the delivery, the requested events and, if any, the description.
    def changes_for(desired)
      changes = { "delivery" => desired.claims["delivery"], "events_requested" => desired.events_requested.dup }
      changes["description"] = desired.description unless Claims.blank?(desired.description)
      changes
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # Runs the block without the deprecation warnings of Kernel#warn, for what the library calls
    # for a caller that was warned already. The setting is one of the process: another thread
    # that is warned meanwhile is not told.
    def self.without_deprecations
      before = Warning[:deprecated]
      Warning[:deprecated] = false
      yield
    ensure
      Warning[:deprecated] = before
    end

    # The +authorization_header+ of the delivery of a stream, +nil+ if it has none.
    def self.delivery_authorization_header(stream)
      header = Claims.object_member(stream.claims, "delivery")&.[]("authorization_header")
      header.is_a?(String) && !header.empty? ? header : nil
    end
  end
end
