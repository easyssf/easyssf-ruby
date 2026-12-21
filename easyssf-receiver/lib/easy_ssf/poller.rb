# frozen_string_literal: true

require "json"
require "time"

# Poll delivery (RFC 8936): the poller and the acknowledgements it owes the transmitter; a port of
# +receiver/poll.go+ of the Go port and of +org.easyssf.receiver.poll+.
#
# A Poller fetches SETs from the poll endpoint of the stream, hands them to the Processor and
# acknowledges them with the next request. The acknowledgements wait in a PollAckStore until a
# request carried them, so that a SET the transmitter was never told about is delivered again.
#
# The parts: PendingAck, PollAckStore and InMemoryPollAckStore, the PollEndpoint, the
# PollerOptions, the PollError and here the Poller.
module EasySsf
  # How long Poller#stop goes on sending pending acknowledgements, batch after batch, and the most
  # one of these requests waits for its response, in seconds.
  FLUSH_TIME = 5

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
    # for want of an endpoint. +fetched+ is the number of SETs the transmitter returned, +settled+
    # the number of them that were acknowledged or reported as invalid, so that the transmitter
    # does not deliver them again, +failures+ what kept a SET from being processed that is not one
    # of the expected reasons.
    PollResult = Data.define(:fetched, :settled, :failures, :skipped, :endpoint_unknown) do
      def initialize(fetched: 0, settled: 0, failures: [].freeze, skipped: false, endpoint_unknown: false)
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
      @empty_response_seen = false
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
    # acknowledgements, in as many requests as their number takes and for FLUSH_TIME at most,
    # unless <tt>PollerOptions#flush_on_stop</tt> says otherwise. The acknowledgements are sent
    # also when the thread ended before, or was never started. A store or a transmitter that
    # fails does not keep the poller from stopping.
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

    # Why the last poll failed or, if it succeeded, why a SET it fetched could not be processed for
    # a reason nobody expected, a failing store for instance; +nil+ if neither or no poll was made
    # yet.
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
        elsif long_polling? && (result.settled.positive? || Internal.monotonic - started >= MIN_HOLD)
          # the transmitter held the request: the next one follows at once. A SET that was
          # neither acknowledged nor reported, as a handler failed on it, is returned at once by
          # the next request: without a pause the transmitter and the handler would be called
          # back to back until the handler recovers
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
        # the poll itself succeeded; a SET that could not be processed for a reason nobody
        # expected still shows, in the health details for instance
        @last_poll_error = result.failures.first
      end
      result
    end

    def poll_requests(endpoint, key, hold, run)
      result = PollResult.new
      more_available = true
      requests = 0
      while more_available && requests < MAX_REQUESTS_PER_POLL
        # a stopped poller fetches no more of a backlog; what it handled is acknowledged by stop
        break if requests.positive? && stopped?(run)

        # only the first request of a poll is held, a backlog is fetched right away
        response = request(endpoint, key, @options.max_events, !(hold && requests.zero?), run)
        result, sets = process_all(result, key, response)
        more_available = response["moreAvailable"] == true && sets.positive?
        requests += 1
      end
      if !hold && !stopped?(run) && pending_size(key).positive?
        # acknowledge right away instead of with the next poll; a long poll sends its next
        # request at once anyway
        result, = process_all(result, key, request(endpoint, key, 0, true, run))
      end
      result
    end

    # Processes the SETs of a poll response: the result with them added, and their number.
    def process_all(result, key, response)
      sets = sets_of(response)
      settled = 0
      failures = []
      sets.each do |jti, encoded|
        done, failure = process(key, jti, encoded)
        settled += 1 if done
        failures << failure unless failure.nil?
      end
      result = result.with(
        fetched: result.fetched + sets.size, settled: result.settled + settled,
        failures: (result.failures + failures).freeze
      )
      [result, sets.size]
    end

    # The number of entries waiting in the store; 0 if it cannot be read, as Go: the
    # acknowledgements then go with the next poll.
    def pending_size(key)
      @store.size(key).to_i
    rescue StandardError
      0
    end

    # Processes one polled SET. The first value says whether the SET was acknowledged or reported
    # as invalid, so that the transmitter does not deliver it again; the second, if not +nil+,
    # what kept it from being processed that is not one of the expected reasons, a store that
    # fails for instance: such a SET is not acknowledged, and the SETs that came with it are
    # processed all the same.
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
        return record(key, PendingAck.ack_error(jti, ErrorCode::INVALID_REQUEST, message))
      end
      ack = nil
      failure = nil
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
          if HandlingError.of(e).nil? && TransmitterUnavailableError.of(e).nil?
            # a handler that failed was logged and is expected to recover; a store that fails is
            # not
            failure = "Could not process SET #{jti}: #{e.message}"
          end
        else
          logger.warn do
            "Rejecting polled SET jti=#{jti} code=#{rejected.code} description=#{rejected.description}"
          end
          ack = PendingAck.ack_error(jti, rejected.code, rejected.description)
        end
      end
      ack.nil? ? [false, failure] : record(key, ack)
    end

    # Records the acknowledgement: whether it was recorded and, if not, why.
    def record(key, ack)
      begin
        @store.record(key, ack)
      rescue StandardError => e # the SET is delivered again
        logger.warn do
          "Could not record the acknowledgement of the polled SET jti=#{ack.jti} error=#{e.message}"
        end
        return [false, "Could not record the acknowledgement of SET #{ack.jti}: #{e.message}"]
      end
      report_pending(key)
      [true, nil]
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
    # caller: the request carries the probe that tells whether the run was stopped. +within+
    # bounds how long the request waits for its response, in seconds, for the flush on stop.
    def request(endpoint, key, max_events, return_immediately, run, within: nil)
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
      timeout = [timeout.nil? || !timeout.positive? ? DEFAULT_HTTP_TIMEOUT : timeout, within].min unless within.nil?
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
      begin
        parsed = poll_response(response.body)
      rescue ArgumentError => e
        completed(started, false)
        raise PollError, "Poll request to #{endpoint} failed: #{e.message}"
      end
      # only a poll response tells that the transmitter took the acknowledgements: after any
      # other answer they stay pending and are sent again, which does no harm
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

    # Parses the body of a poll response. RFC 8936, section 2.3: the response to a poll request is
    # a JSON document with the member +sets+, a JSON object that is empty if there are no SETs.
    # Anything else is not the answer of a poll endpoint: taken for "no SETs" it would let a
    # transmitter that does not deliver look like one that has nothing to deliver. An empty body
    # and a JSON object without +sets+ are taken for that only where
    # <tt>PollerOptions#allow_empty_response</tt> says so.
    #
    # Raises ArgumentError if the body is not a poll response.
    def poll_response(body)
      empty = body.to_s.strip.empty?
      response = {}
      unless empty
        begin
          response = Claims.parse(body)
        rescue ArgumentError
          raise ArgumentError, "the response is not a JSON object (RFC 8936, section 2.3)"
        end
      end
      if empty || !response.key?("sets")
        unless @options.allow_empty_response
          raise ArgumentError, "the response has no body (RFC 8936, section 2.3)" if empty

          raise ArgumentError, "the response has no 'sets' member (RFC 8936, section 2.3)"
        end
        warn_about_empty_response(empty)
        return response
      end
      unless response["sets"].is_a?(Hash)
        raise ArgumentError, "the 'sets' member of the response is not a JSON object (RFC 8936, section 2.3)"
      end

      response
    end

    def warn_about_empty_response(empty)
      first = @mutex.synchronize do
        seen = @empty_response_seen
        @empty_response_seen = true
        !seen
      end
      return unless first

      logger.warn do
        "The poll endpoint answered #{empty ? "without a body" : "without a 'sets' member"}, which is taken " \
          "for a response without SETs as configured. RFC 8936, section 2.3 requires an empty 'sets' object; " \
          "this is logged once transmitter=#{@options.transmitter}"
      end
    end

    def completed(started, success)
      @metrics.poll_completed(@options.transmitter, Internal.monotonic - started, success)
    end

    # Sends the pending acknowledgements with requests that ask for no SETs, best effort: a
    # request carries a batch (<tt>PollerOptions#max_ack_batch</tt>), so there are as many as it
    # takes, until one fails, one leaves as many pending as there were or FLUSH_TIME is over; the
    # time that is left is also the most a request waits for its response. What is left is sent
    # with the next poll, by a store that outlives the process, or delivered again by the
    # transmitter.
    def flush_acks
      endpoint = current_endpoint
      return if endpoint.nil?

      key = ack_key_for(endpoint)
      pending = pending_size(key)
      return if pending.zero? || !@polling.try_lock

      begin
        pending = flush_batches(endpoint, key, pending)
      rescue StandardError => e # best effort
        logger.debug do
          "Could not acknowledge the pending SETs before stopping, they are sent with the next poll " \
            "error=#{e.message}"
        end
        return
      ensure
        @polling.unlock
      end
      if pending.positive?
        logger.debug do
          "Stopping with pending acknowledgements, they are sent with the next poll pending=#{pending}"
        end
      else
        logger.debug { "Acknowledged the pending SETs before stopping" }
      end
    end

    # Sends batch after batch and returns how many acknowledgements are left.
    def flush_batches(endpoint, key, pending)
      deadline = Internal.monotonic + FLUSH_TIME
      while pending.positive?
        remaining = deadline - Internal.monotonic
        raise Faraday::TimeoutError, "the acknowledgements were not sent within #{FLUSH_TIME} seconds" unless
          remaining.positive?

        request(endpoint, key, 0, true, nil, within: remaining)
        left = pending_size(key)
        # a store that cannot tell (0) or one that keeps what was sent
        return left if left.zero? || left >= pending

        pending = left
      end
      pending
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
