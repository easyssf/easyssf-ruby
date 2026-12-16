# frozen_string_literal: true

# Poll delivery (RFC 8936): the poller and the acknowledgements it owes the transmitter; a port of
# +receiver/poll.go+ of the Go port and of +org.easyssf.receiver.poll+.
#
# A Poller fetches SETs from the poll endpoint of the stream, hands them to the Processor and
# acknowledges them with the next request. The acknowledgements wait in a PollAckStore until a
# request carried them, so that a SET the transmitter was never told about is delivered again.
#
# The parts: +poll/ack_store+ (PendingAck, PollAckStore and InMemoryPollAckStore), and here the
# PollEndpoint, the PollerOptions, the PollError and the Poller.

require "json"
require "time"

require_relative "errors"
require_relative "metrics"
require_relative "authorizer"
require_relative "transmitter"
require_relative "verifier"
require_relative "processor"
require_relative "poll/ack_store"

module EasySsf
  # Supplies the poll endpoint: anything that responds to +call+, takes no argument and returns
  # the URL (a String), +nil+ (or a blank String) as long as it is not known: the stream is still
  # being registered. A lambda, a Method (<tt>stream.method(:poll_endpoint_url)</tt> of a
  # ReceiverStream) or an object; the +PollEndpoint+ callable of the Python port. It is called on
  # the thread of the poller and on the threads that call Poller#poll_now and Poller#stop.
  module PollEndpoint
    # The poll endpoint, +nil+ as long as it is not known.
    def call
      raise NotImplementedError, "#{self.class.name} does not implement call"
    end
  end

  # A PollEndpoint that is known in advance.
  def self.fixed_poll_endpoint(url)
    url = url.nil? ? nil : url.to_s.dup.freeze
    -> { url }
  end

  # How a Poller polls. Read when the poller works. Start from EasySsf.default_poller_options or
  # PollerOptions.from_config and change what differs with +with+.
  #
  # The members, all keywords of +new+ (durations are seconds, Integer or Float):
  #
  # +ack_store+:: keeps the acknowledgements until a poll request carried them (a PollAckStore);
  #               an InMemoryPollAckStore by default.
  # +policy+:: checks the poll endpoint of the stream and decides which redirects are followed (a
  #            UriPolicy); the strict one (https, or http on loopback) by default.
  # +max_ack_batch+:: the most acknowledgements and error reports one request carries, the rest
  #                   goes with the next one; 1000 by default.
  # +metrics+:: records the polls (a Metrics). Nothing by default.
  # +interval+:: the time between two polls, 30 seconds by default. With long polling, the pause
  #              after a failed request or after a transmitter answered an empty long poll at once.
  # +initial_delay+:: how long the poller waits after Poller#start before the first poll, nothing
  #                   by default.
  # +endpoint_retry+:: how soon the poller looks again while the poll endpoint of the stream is
  #                    not known yet, one second by default; never longer than the interval.
  # +long_polling_hold+:: switches to long polling (RFC 8936, section 2.5) when positive: the
  #                       first request of a poll asks the transmitter to hold it until SETs are
  #                       available (<tt>returnImmediately: false</tt>), and a running poller
  #                       sends the next request as soon as a response was handled. The value is
  #                       how long the transmitter holds a request, part of the agreement with it
  #                       (section 2.2); the request waits that long plus LONG_POLL_MARGIN for the
  #                       response. Zero, the default, is short polling.
  # +flush_on_stop+:: whether Poller#stop sends the pending acknowledgements with a last request,
  #                   so that the transmitter does not deliver the SETs again after a restart;
  #                   +true+ by default.
  # +max_events+:: the maximum number of SETs fetched with one request, 100 by default.
  # +transmitter+:: the issuer of the transmitter that is polled, for the metrics and as the key
  #                 of its acknowledgements in the +ack_store+; the poll endpoint if +nil+.
  # +rate_limit_fallback+:: how long to pause polling after a 429 Too Many Requests without a
  #                         +Retry-After+ header; zero, the default, polls again at the regular
  #                         interval.
  # +max_pause+:: the longest pause a +Retry-After+ header or the rate limit fallback can cause,
  #               5 minutes by default.
  # +timeout+:: how long a request that is answered immediately waits for the response;
  #             DEFAULT_HTTP_TIMEOUT if +nil+.
  # +max_response_size+:: the largest poll response read, in bytes; MAX_RESPONSE_SIZE if +nil+.
  # +clock+:: the clock the pauses the transmitter asks for are measured by; the system clock by
  #           default.
  # +logger+:: where the poller logs; EasySsf.logger if +nil+.
  PollerOptions = Data.define(
    :ack_store, :policy, :max_ack_batch, :metrics, :interval, :initial_delay, :endpoint_retry, :long_polling_hold,
    :flush_on_stop, :max_events, :transmitter, :rate_limit_fallback, :max_pause, :timeout, :max_response_size,
    :clock, :logger
  ) do
    # The options of a PollConfig: the interval, the initial delay, the SETs per request, the
    # long polling hold if long polling is on, and the rate limit fallback and maximum pause. The
    # rest keeps its default.
    def self.from_config(config)
      new(
        interval: config.interval, initial_delay: config.initial_delay, max_events: config.max_events,
        long_polling_hold: config.long_polling ? config.long_polling_hold : 0,
        rate_limit_fallback: config.rate_limit.fallback_backoff, max_pause: config.rate_limit.max_backoff
      )
    end

    def initialize(ack_store: nil, policy: nil, max_ack_batch: 1000, metrics: nil, interval: 30, initial_delay: 0,
                   endpoint_retry: 1, long_polling_hold: 0, flush_on_stop: true, max_events: 100, transmitter: nil,
                   rate_limit_fallback: 0, max_pause: 300, timeout: nil, max_response_size: nil, clock: nil,
                   logger: nil)
      policy ||= UriPolicy.new
      clock ||= SYSTEM_CLOCK
      super
    end

    # Whether the options ask for long polling.
    def long_polling?
      long_polling_hold.positive?
    end
  end

  # The defaults: short polling every 30 seconds, 100 SETs and 1000 acknowledgements per request,
  # a flush on stop, pauses of at most 5 minutes.
  def self.default_poller_options
    PollerOptions.new
  end

  # A poll request failed. The message is what failed, followed by the message of the cause if
  # there is one.
  class PollError < Error
    # What failed, without the cause.
    attr_reader :detail

    # +message+ says what failed, +cause+ is the underlying error, +nil+ if the transmitter
    # answered with an error status.
    def initialize(message, cause: nil)
      @detail = message
      @cause = cause
      super(cause.nil? ? message : "#{message}: #{cause.message}")
    end
  end

  # Fetches SETs from the poll endpoint of the transmitter (RFC 8936).
  #
  # A SET is acknowledged once it was handled. An invalid SET is reported as an error to the
  # transmitter. A SET that could not be handled is neither acknowledged nor reported, the
  # transmitter delivers it again with a later poll. Acknowledgements and error reports ride on
  # the next poll request (section 2.4) and wait in the PollAckStore until that request succeeded.
  #
  # By default the poller polls at a fixed interval and asks the transmitter to answer right away
  # (<tt>returnImmediately: true</tt>, short polling). With long polling
  # (<tt>PollerOptions#long_polling_hold</tt>) it keeps one request outstanding instead. A backlog
  # is fetched with immediate requests in both modes.
  #
  # Until the poll endpoint of the stream is known, typically because the StreamRegistrar is
  # still registering the stream when the poller starts, the poller looks again every
  # <tt>PollerOptions#endpoint_retry</tt> rather than waiting the interval. #wake_up ends the
  # pause between two polls altogether; Transmitter#start arranges for it when the stream is
  # registered, so that the first poll follows the registration at once.
  #
  # Poll requests are not retried: the poller has its interval, and a 429 or 503 pauses it.
  #
  # == Threads
  #
  # #start returns at once; the polls run on one thread the poller owns (+easyssf-poller+), and
  # the handlers of the Processor run on it. #poll_now polls on the thread of the caller. One
  # poll runs at a time. Safe for concurrent use: the readers of the state are guarded by a
  # Mutex that is never held across a request, the PollAckStore or the Processor.
  #
  # #stop does not kill the thread. It sets a flag, wakes the thread from the pause between two
  # polls (the interval, the wait for the endpoint, the pause the transmitter asked for, the
  # initial delay) and waits for it to end. A poll that is under way ends first: the SETs of a
  # response that arrived are processed, further requests of a backlog are not sent. The request
  # that is under way is not interrupted. It carries a probe,
  # <tt>request.options.context[:cancelled]</tt> (a callable that returns +true+ once the poller
  # was stopped), which a transport that holds a request can ask: the in-process adapter of
  # +easyssf-test+ does and ends a held long poll within milliseconds. The adapters of Faraday
  # do not look at it, so on a real socket #stop waits until the transmitter answers the long
  # poll or the request times out: at most the long polling hold plus LONG_POLL_MARGIN (the
  # timeout of a short poll otherwise). Keep the hold short where a fast shutdown matters.
  class Poller
    # How many requests one poll sends at most while the transmitter reports +moreAvailable+.
    MAX_REQUESTS_PER_POLL = 100
    # A long poll that comes back empty faster than this (seconds) was not held: the transmitter
    # does not support long polling, and the poller waits the interval before the next request.
    MIN_HOLD = 1
    private_constant :MAX_REQUESTS_PER_POLL, :MIN_HOLD

    # One run of the polling thread: the thread, whether #stop ended it, and whether #wake_up
    # ended its pause.
    Run = Struct.new(:thread, :stopped, :woken)
    # What a poll did: how many SETs it fetched, whether it made no request, and whether that was
    # for want of an endpoint.
    PollResult = Data.define(:fetched, :skipped, :endpoint_unknown) do
      def initialize(fetched: 0, skipped: false, endpoint_unknown: false)
        super
      end
    end
    private_constant :Run, :PollResult

    # How the poller polls, a PollerOptions with the defaults filled in.
    attr_reader :options

    # +client+ is the Faraday::Connection the transmitter is called with. +authorizer+ authorizes
    # the requests: an Authorizer, a TokenProvider sent as bearer token, or +nil+ for no
    # authorization. +endpoint+ supplies the poll endpoint (a PollEndpoint: anything that
    # responds to +call+), +nil+ as long as it is not known. +processor+ processes the SETs (a
    # Processor). +options+ is how the poller polls (a PollerOptions),
    # EasySsf.default_poller_options if +nil+.
    #
    # Raises ArgumentError if the endpoint does not respond to +call+ or an option is out of
    # range: interval, max events, max ack batch, max pause and endpoint retry must be positive,
    # the long polling hold not negative.
    def initialize(client, authorizer, endpoint, processor, options: nil)
      options ||= EasySsf.default_poller_options
      unless endpoint.respond_to?(:call)
        raise ArgumentError, "a PollEndpoint responds to call, #{endpoint.class.name} does not " \
                             "(see EasySsf.fixed_poll_endpoint)"
      end
      unless [options.interval, options.max_events, options.max_ack_batch, options.max_pause,
              options.endpoint_retry].all? { |value| value.is_a?(Numeric) && value.positive? }
        raise ArgumentError,
              "PollerOptions interval, max events, max ack batch, max pause and endpoint retry must be positive"
      end
      unless options.long_polling_hold.is_a?(Numeric) && !options.long_polling_hold.negative?
        raise ArgumentError, "PollerOptions#long_polling_hold must not be negative"
      end

      @options = options.with(
        ack_store: options.ack_store || InMemoryPollAckStore.new, metrics: options.metrics || NoopMetrics.new,
        policy: options.policy || UriPolicy.new, clock: options.clock || SYSTEM_CLOCK
      )
      @store = @options.ack_store
      @metrics = @options.metrics
      @client = client
      @authorizer = BearerToken.of(authorizer)
      @endpoint = endpoint
      @processor = processor
      # held while a poll runs, by the thread that polls: one poll at a time
      @polling = Mutex.new
      # one stop at a time waits for the thread and flushes
      @stopping = Mutex.new
      # guards the run and what the readers below return; never held across a request, the store
      # or the processor
      @mutex = Mutex.new
      # wakes the thread from its pauses, for stop and wake_up
      @wake = ConditionVariable.new
      @run = nil
      @paused_until = nil
      @last_poll_at = nil
      @last_successful_poll_at = nil
      @last_poll_error = nil
    end

    # Whether the poller long polls.
    def long_polling?
      @options.long_polling?
    end

    # Where the poller logs.
    def logger
      @options.logger || EasySsf.logger
    end

    # Starts polling the transmitter on a thread of the poller and returns at once: periodically,
    # or with one request always outstanding when long polling, until #stop is called. Without
    # it, SETs are only fetched by calling #poll_now. Calling it again while running has no
    # effect; once the thread ended, #start starts another.
    def start
      @mutex.synchronize do
        next unless @run.nil?

        run = @run = Run.new(nil, false, false)
        run.thread = Thread.new { poll_in_background(run) }
        run.thread.name = "easyssf-poller"
        run.thread.report_on_exception = false
      end
      nil
    end

    # Stops polling: ends the polling thread and waits for it, and sends the pending
    # acknowledgements with a last request unless <tt>PollerOptions#flush_on_stop</tt> says
    # otherwise. The acknowledgements are sent also when the thread ended before, or was never
    # started.
    #
    # The thread is woken from its pause; a poll under way ends first, see the note on threads of
    # the class for how long a held long poll can take. Called on the polling thread itself (by a
    # handler), it only tells the thread to end after the SET at hand: the thread cannot wait for
    # itself, and the acknowledgements go with the #stop of the owner.
    def stop
      run = @mutex.synchronize do
        run = @run
        @run = nil
        run.stopped = true unless run.nil?
        @wake.broadcast
        run
      end
      return nil if !run.nil? && run.thread.equal?(Thread.current)

      @stopping.synchronize do
        run&.thread&.join
        flush_acks if @options.flush_on_stop
      end
      nil
    end

    # Whether the polling thread runs.
    def running?
      @mutex.synchronize { !@run.nil? }
    end

    # Ends the pause between two polls, so that the next poll runs now, on the poller's thread
    # and with its error handling: the interval, the wait for the poll endpoint, and the wait
    # while the transmitter asked not to be polled (the poll then finds the pause still on and
    # waits again). Not the initial delay, and not a request that is under way. Does nothing
    # while the poller is not running; #poll_now polls on the caller's thread regardless.
    def wake_up
      @mutex.synchronize do
        next if @run.nil?

        @run.woken = true
        @wake.broadcast
      end
      nil
    end

    # When the transmitter was last polled (a Time), +nil+ if it was not polled yet.
    def last_poll_at
      @mutex.synchronize { @last_poll_at }
    end

    # When the transmitter was last polled successfully (a Time), +nil+ if never.
    def last_successful_poll_at
      @mutex.synchronize { @last_successful_poll_at }
    end

    # Why the last poll failed, +nil+ if it succeeded or none was made yet.
    def last_poll_error
      @mutex.synchronize { @last_poll_error }
    end

    # Until when the transmitter asked not to be polled (a Time), +nil+ if it did not or the
    # pause is over.
    def paused_until
      now = @options.clock.call
      @mutex.synchronize { !@paused_until.nil? && @paused_until > now ? @paused_until : nil }
    end

    # The number of acknowledgements and error reports waiting for the next poll request; 0 if
    # the store cannot tell or the poll endpoint, the key of the acknowledgements when
    # <tt>PollerOptions#transmitter</tt> is not set, is not known yet.
    def pending_ack_count
      key = Claims.blank?(@options.transmitter) ? current_endpoint : @options.transmitter
      key.nil? ? 0 : pending_size(key)
    end

    # Fetches and processes the SETs that are available at the transmitter and acknowledges them,
    # on the thread of the caller, with the request answered immediately whether or not long
    # polling is on. One poll runs at a time: a call while another is in progress returns right
    # away.
    #
    # Returns the number of SETs fetched, 0 as well if the poll endpoint is not known yet, the
    # transmitter asked to slow down or a poll is in progress.
    #
    # Raises PollError if a poll request failed, and UriPolicyError if the poll endpoint is not
    # acceptable to the policy.
    def poll_now
      unless @polling.try_lock
        logger.debug { "Not polling, a poll is in progress" }
        return 0
      end
      begin
        poll(false, nil).fetched
      ensure
        @polling.unlock
      end
    end

    def inspect
      mode = long_polling? ? "long polling" : "short polling"
      "#<#{self.class.name} #{(@options.transmitter || current_endpoint || "?").inspect} #{mode} " \
        "running=#{running?}>"
    end

    private

    # The body of the thread.
    def poll_in_background(run)
      poll_until_stopped(run)
    rescue StandardError => e
      logger.error { "The poller of the SSF transmitter ended with an error error=#{e.class}: #{e.message}" }
    ensure
      # the thread clears its own run when it ends, so that running? tells the truth and start
      # works again; not when stop took the run already
      @mutex.synchronize { @run = nil if @run.equal?(run) }
    end

    def poll_until_stopped(run)
      options = @options
      # the initial delay ends with stop only, as in the other ports
      return if options.initial_delay.positive? && !pause(run, options.initial_delay, wakeable: false)

      loop do
        # a wake-up that arrived before this poll is used up by it; one that arrives during the
        # poll ends the pause after it
        @mutex.synchronize do
          return if run.stopped

          run.woken = false
        end
        started = Internal.monotonic
        result, error = poll_locked(run)
        # what a poll that stop ended failed with is not the transmitter's failure
        return if stopped?(run)

        wait = options.interval
        if !error.nil?
          logger.warn { "Could not poll the SSF transmitter error=#{error.message}" }
        elsif result.endpoint_unknown
          # the stream is still being registered: look again soon
          wait = [options.endpoint_retry, options.interval].min
        elsif result.skipped
          wait = pause_while_skipped
        elsif long_polling? && (result.fetched.positive? || Internal.monotonic - started >= MIN_HOLD)
          # the transmitter held the request: the next one follows at once
          wait = 0
        end
        return if wait.positive? && !pause(run, wait)
      end
    end

    # Waits for the given seconds, until stop ends the run or, if +wakeable+, until wake_up ends
    # the pause; +false+ if the run was stopped.
    def pause(run, seconds, wakeable: true)
      deadline = Internal.monotonic + seconds
      @mutex.synchronize do
        until run.stopped || (wakeable && run.woken)
          remaining = deadline - Internal.monotonic
          break unless remaining.positive?

          @wake.wait(@mutex, remaining)
        end
        !run.stopped
      end
    end

    # Whether stop ended the run; never for +nil+, the poll of a caller of poll_now.
    def stopped?(run)
      return false if run.nil?

      @mutex.synchronize { run.stopped }
    end

    # One poll of the thread, unless another poll is in progress: the result and the error it
    # failed with, reported by the caller, the next poll tries again.
    def poll_locked(run)
      return [PollResult.new(skipped: true), nil] unless @polling.try_lock

      begin
        [poll(long_polling?, run), nil]
      rescue StandardError => e
        [PollResult.new, e]
      ensure
        @polling.unlock
      end
    end

    def pause_while_skipped
      resumes = paused_until
      unless resumes.nil?
        until_resume = resumes - @options.clock.call
        return until_resume if until_resume > @options.interval
      end
      @options.interval
    end

    # The poll endpoint, +nil+ as long as it is not known.
    def current_endpoint
      endpoint = @endpoint.call
      Claims.blank?(endpoint) ? nil : endpoint.to_s
    end

    def ack_key_for(endpoint)
      Claims.blank?(@options.transmitter) ? endpoint : @options.transmitter
    end

    # One poll with the polling lock held: +hold+ asks the transmitter to hold the first request,
    # +run+ is the run of the thread the poll belongs to, +nil+ on the thread of a caller.
    def poll(hold, run)
      endpoint = current_endpoint
      if endpoint.nil?
        logger.debug { "Not polling, the poll endpoint of the SSF stream is not known yet" }
        return PollResult.new(skipped: true, endpoint_unknown: true)
      end
      resumes = paused_until
      unless resumes.nil?
        logger.debug { "Not polling, the SSF transmitter asked to wait until=#{resumes.utc.iso8601}" }
        return PollResult.new(skipped: true)
      end
      return PollResult.new(skipped: true) if stopped?(run)

      polled_at = @options.clock.call
      @mutex.synchronize { @last_poll_at = polled_at }
      begin
        result = poll_requests(endpoint, ack_key_for(endpoint), hold, run)
      rescue StandardError => e
        # a request that stop ended says nothing about the transmitter
        @mutex.synchronize { @last_poll_error = e.message } unless stopped?(run)
        raise
      end
      succeeded_at = @options.clock.call
      @mutex.synchronize do
        @last_successful_poll_at = succeeded_at
        @last_poll_error = nil
      end
      result
    end

    def poll_requests(endpoint, key, hold, run)
      fetched = 0
      more_available = true
      requests = 0
      while more_available && requests < MAX_REQUESTS_PER_POLL
        # a stopped poller fetches no more of a backlog; what it handled is acknowledged by stop
        break if requests.positive? && stopped?(run)

        # only the first request of a poll is held, a backlog is fetched right away
        response = request(endpoint, key, @options.max_events, !(hold && requests.zero?), run)
        sets = sets_of(response)
        sets.each { |jti, encoded| process(key, jti, encoded) }
        fetched += sets.size
        more_available = response["moreAvailable"] == true && !sets.empty?
        requests += 1
      end
      if !hold && !stopped?(run) && pending_size(key).positive?
        # acknowledge right away instead of with the next poll; a long poll sends its next
        # request at once anyway
        sets = sets_of(request(endpoint, key, 0, true, run))
        sets.each { |jti, encoded| process(key, jti, encoded) }
        fetched += sets.size
      end
      PollResult.new(fetched: fetched)
    end

    # The number of entries waiting in the store; 0 if it cannot be read, as Go: the
    # acknowledgements then go with the next poll.
    def pending_size(key)
      @store.size(key).to_i
    rescue StandardError
      0
    end

    def process(key, jti, encoded_set)
      # the key of a SET in the response is its jti (RFC 8936, section 2.4). A SET listed under
      # another key would be acknowledged under a key that is not its own, so it is reported
      # under that key instead of handled; one that does not parse is left to the verifier, which
      # rejects it the same way
      set_jti = Claims.string_member(EasySsf.unverified_payload(encoded_set), "jti")
      if !set_jti.nil? && set_jti != jti
        message = "The SET has the jti #{set_jti.inspect} but is listed under #{jti.inspect}"
        logger.warn { "Rejecting polled SET: #{message} jti=#{jti}" }
        @metrics.set_received(@options.transmitter, DeliveryMethod::POLL, SetOutcome::INVALID)
        record(key, PendingAck.ack_error(jti, ErrorCode::INVALID_REQUEST, message))
        return
      end
      ack = nil
      begin
        @processor.process(encoded_set, DeliveryMethod::POLL)
        ack = PendingAck.ack(jti)
      rescue InProgressError
        # another instance is on it, the transmitter delivers the SET again
        logger.debug { "Not acknowledging polled SET, another instance is handling it jti=#{jti}" }
      rescue StandardError => e # every failure of a SET is the poller's to report
        rejected = RejectedError.of(e)
        if rejected.nil?
          # not acknowledged, the transmitter delivers the SET again
          logger.warn { "Could not process polled SET jti=#{jti} error=#{e.message}" }
        else
          logger.warn do
            "Rejecting polled SET jti=#{jti} code=#{rejected.code} description=#{rejected.description}"
          end
          ack = PendingAck.ack_error(jti, rejected.code, rejected.description)
        end
      end
      record(key, ack) unless ack.nil?
    end

    def record(key, ack)
      begin
        @store.record(key, ack)
      rescue StandardError => e # the SET is delivered again
        logger.warn do
          "Could not record the acknowledgement of the polled SET jti=#{ack.jti} error=#{e.message}"
        end
      end
      report_pending(key)
    end

    def report_pending(key)
      size = @store.size(key)
    rescue StandardError
      nil # nothing to report then
    else
      @metrics.pending_acks_changed(@options.transmitter, size)
    end

    # Sends one poll request with the pending acknowledgements and returns the parsed response
    # body (a Hash): the one method that sends a poll request, for a poll as well as for the
    # acknowledgements flushed on stop, so that no path sends the access token around the URI
    # policy. +run+ is the run of the thread the request belongs to, +nil+ on the thread of a
    # caller: the request carries the probe that tells whether the run was stopped.
    def request(endpoint, key, max_events, return_immediately, run)
      options = @options
      # the endpoint of a registered stream comes from the transmitter: checked like a configured
      # one, the receiver's token must not go to http
      options.policy.check_endpoint(endpoint, "the poll endpoint of the SSF stream")
      begin
        pending = @store.pending(key, options.max_ack_batch).to_a
      rescue StandardError => e
        raise PollError.new("Could not read the pending acknowledgements", cause: e)
      end
      timeout = options.timeout
      timeout = options.long_polling_hold + LONG_POLL_MARGIN if !return_immediately && options.long_polling?
      started = Internal.monotonic
      begin
        # not retried: the poller has its interval, and a 429 or 503 pauses it below
        response = EasySsf.exchange(
          @client, "POST", endpoint,
          authorizer: @authorizer, policy: options.policy, retry_options: RetryOptions.new, timeout: timeout,
          max_response_size: options.max_response_size,
          json_body: JSON.generate(request_body(pending, max_events, return_immediately)), endpoint: Endpoint::POLL,
          context: run.nil? ? nil : { cancelled: -> { stopped?(run) } }
        )
      rescue StandardError => e
        # a request that stop ended is no failed poll of the transmitter
        completed(started, false) unless stopped?(run)
        raise PollError.new("Poll request to #{endpoint} failed", cause: e)
      end
      unless response.successful?
        completed(started, false)
        pause_if_asked(response)
        raise PollError, "Poll request to #{endpoint} failed with status #{response.status}"
      end
      parsed = parse(response, endpoint, started)
      unless pending.empty?
        begin
          @store.remove(key, pending.map(&:jti))
        rescue StandardError => e # sent again with the next request, the transmitter ignores it
          logger.warn { "Could not remove the delivered acknowledgements error=#{e.message}" }
        end
        report_pending(key)
      end
      completed(started, true)
      parsed
    end

    # The body of a poll request (RFC 8936, section 2.2) with the pending acknowledgements and
    # error reports (section 2.4).
    def request_body(pending, max_events, return_immediately)
      acks = []
      errs = {}
      pending.each do |ack|
        if ack.error?
          report = { "err" => ack.error }
          report["description"] = ack.description unless Claims.blank?(ack.description)
          errs[ack.jti] = report
        else
          acks << ack.jti
        end
      end
      body = { "maxEvents" => max_events, "returnImmediately" => return_immediately }
      body["ack"] = acks unless acks.empty?
      body["setErrs"] = errs unless errs.empty?
      body
    end

    # The JSON object of a successful poll response, empty if the body is empty or another JSON
    # value.
    def parse(response, endpoint, started)
      text = response.text
      return {} if text.strip.empty?

      value = JSON.parse(text)
      value.is_a?(Hash) ? value : {}
    rescue JSON::ParserError => e
      completed(started, false)
      raise PollError.new("Poll request to #{endpoint} failed: the response is not JSON", cause: e)
    end

    def completed(started, success)
      @metrics.poll_completed(@options.transmitter, Internal.monotonic - started, success)
    end

    # Sends the pending acknowledgements with a request that asks for no SETs, best effort.
    def flush_acks
      endpoint = current_endpoint
      return if endpoint.nil?

      key = ack_key_for(endpoint)
      return if pending_size(key).zero? || !@polling.try_lock

      begin
        request(endpoint, key, 0, true, nil)
        logger.debug { "Acknowledged the pending SETs before stopping" }
      rescue StandardError => e # best effort
        logger.debug do
          "Could not acknowledge the pending SETs before stopping, they are sent with the next poll " \
            "error=#{e.message}"
        end
      ensure
        @polling.unlock
      end
    end

    # Honours a +Retry-After+ header in seconds on 429 and 503 (RFC 9110, section 10.2.3), and
    # the rate limit fallback on a 429 without one; a date instead of seconds is treated like no
    # header.
    def pause_if_asked(response)
      options = @options
      wait = 0
      if [429, 503].include?(response.status)
        value = response.header("Retry-After").to_s.strip
        wait = value.to_i if value.match?(/\A[0-9]+\z/)
      end
      wait = options.rate_limit_fallback if wait.zero? && response.status == 429
      return unless wait.positive?

      resumes = options.clock.call + [wait, options.max_pause].min
      @mutex.synchronize { @paused_until = resumes }
    end

    # The SETs of a poll response by +jti+, in the order of their +jti+ so that the order is
    # deterministic.
    def sets_of(response)
      sets = Claims.object_member(response, "sets") || {}
      sets.keys.sort.map { |jti| [jti, string_of(sets[jti])] }
    end

    # A JSON value as text: a String as it is, +nil+ as the empty String, anything else as its
    # JSON.
    def string_of(value)
      return "" if value.nil?

      value.is_a?(String) ? value : JSON.generate(value)
    end
  end
end
