# frozen_string_literal: true

# Processing of a received SET independent of how it was delivered: verify it, skip it if it was
# processed before, hand it to the handlers. The port of +receiver/processor.go+ and of
# +processor.py+ of the Python port.
module EasySsf
  # Processes a received SET independent of how it was delivered: verifies it, skips it if it was
  # processed before and hands it to the handlers.
  #
  # With a JtiDedupStore the SET is claimed while the handlers run. A +claim_renewal+ keeps the
  # claim alive while a handler runs longer than the store's lease; without it the lease bounds
  # the handlers.
  #
  # The handlers run one after the other on the thread that calls #process, as in the Go port
  # (the Python port moves sync handlers to worker threads because its event loop must not block;
  # there is no loop here). Safe for concurrent use: several threads process SETs at once, and
  # the handlers are then called from several threads.
  class Processor
    # The verifier of the SETs.
    attr_reader :verifier
    # The dedup store, +nil+ if duplicates are processed.
    attr_reader :dedup_store
    # How SETs are processed, a ProcessorOptions.
    attr_reader :options
    # Where the processor records what it does, a Metrics.
    attr_reader :metrics
    # Where the processor logs.
    attr_reader :logger

    # +verifier+ verifies the SETs (a Verifier), +dedup_store+ skips SETs processed before (a
    # JtiDedupStore), +nil+ processes duplicates; +options+ is how SETs are processed beyond that
    # (a ProcessorOptions), the defaults if +nil+.
    def initialize(verifier, dedup_store: nil, options: nil)
      @verifier = verifier
      @dedup_store = dedup_store
      @options = options.nil? ? ProcessorOptions.new : options
      @metrics = @options.metrics.nil? ? NoopMetrics.new : @options.metrics
      @logger = @options.logger.nil? ? EasySsf.logger : @options.logger
      @understood = @options.understood_subject_members.nil? ? MEMBERS : @options.understood_subject_members
      @lock = Mutex.new
      @handlers = [].freeze # replaced, never mutated: a SET in flight keeps the handlers it started with
    end

    # The handlers, in the order they are called; a copy.
    def handlers
      @lock.synchronize { @handlers }.dup
    end

    # Adds handlers; every handler is called, in order, for every verified SET. A callable (a
    # Proc, a Method, an object that responds to +call+) is wrapped with EasySsf.as_handler; a
    # block is a handler too. Returns the processor.
    def add_handler(*handlers, &block)
      handlers << block unless block.nil?
      added = handlers.map { |handler| EasySsf.as_handler(handler) }
      @lock.synchronize { @handlers = (@handlers + added).freeze }
      self
    end

    # The number of handlers.
    def handler_count
      @lock.synchronize { @handlers }.size
    end

    # Verifies and handles the given SET, in JWS compact serialization; +delivery+ is how it
    # arrived (a DeliveryMethod, its name or a Symbol). Returns a ProcessingResult.
    #
    # Raises RejectedError if the SET is invalid, with the error code of RFC 8935;
    # TransmitterUnavailableError if the keys could not be obtained, deliver the SET again;
    # InProgressError if another instance is handling the SET, deliver it again. Also when the
    # claim of this instance was taken over while its handlers ran, because they outlived the
    # lease: the handlers may have succeeded here, but the SET belongs to the instance that took
    # it over, which records and acknowledges it. Acknowledging it here as well would let a
    # failure there go unnoticed by the transmitter. HandlingError if a handler failed; every
    # handler ran, the SET is forgotten and expected to be delivered again. StoreError if the
    # dedup store failed.
    def process(encoded_set, delivery)
      delivery = DeliveryMethod.of(delivery)
      token, event = verified(encoded_set, delivery)
      issuer = token.issuer
      claim = claim_of(token, issuer, delivery)
      return ProcessingResult.new(outcome: ProcessingOutcome::DUPLICATE, token: token) if claim.nil?

      @logger.debug do
        aliases = event.event_types.map { |event_type| EventTypes.alias_of(event_type) }
        "Received SET jti=#{token.jti} transmitter=#{issuer} delivery=#{delivery} events=#{aliases.join(",")}"
      end
      if event.has_event?(EventTypes::SSF_STREAM_VERIFICATION)
        @logger.info { "Received stream verification event transmitter=#{issuer} jti=#{token.jti}" }
      end

      renewal = start_renewal(token, claim)
      begin
        failed, first = run_handlers(event, token, issuer)
      ensure
        # the claim as last renewed; a taken-over one no longer belongs to this instance, so the
        # outcome of the handlers is neither recorded nor acknowledged
        claim, owned = renewal.stop
      end

      unless first.nil?
        forget(token, claim) if owned
        @metrics.set_received(issuer, delivery, SetOutcome::FAILED)
        raise HandlingError.new(first[0], first[1], failed)
      end
      record(token, claim, owned, issuer, delivery)
      @metrics.set_received(issuer, delivery, SetOutcome::HANDLED)
      event.event_types.each { |event_type| @metrics.event_handled(issuer, event_type, delivery) }
      ProcessingResult.new(outcome: ProcessingOutcome::HANDLED, token: token)
    end

    # The issuer of a SET that was not verified, for the metrics: anyone who reaches the push
    # endpoint chooses it, so only the issuer of a transmitter of this receiver is passed on, and
    # every other SET counts as one of no known transmitter, +nil+. The verifier tells with the
    # optional +knows_issuer?+ (KnowsIssuer).
    def known_issuer(encoded_set)
      unverified = EasySsf.unverified_issuer(encoded_set)
      return unverified if @verifier.respond_to?(:knows_issuer?) && @verifier.knows_issuer?(unverified)

      nil
    end

    def inspect
      "#<#{self.class.name} verifier=#{@verifier.inspect} handlers=#{handler_count}>"
    end

    private

    # The verified SET and its EventContext, counted as unavailable or invalid if it cannot be
    # verified.
    def verified(encoded_set, delivery)
      verify(encoded_set, delivery)
    rescue TransmitterUnavailableError
      @metrics.set_received(known_issuer(encoded_set), delivery, SetOutcome::UNAVAILABLE)
      raise
    rescue StandardError
      @metrics.set_received(known_issuer(encoded_set), delivery, SetOutcome::INVALID)
      raise
    end

    def verify(encoded_set, delivery)
      token = @verifier.verify(encoded_set)
      subject_issuers = @options.subject_issuers&.call(token.issuer)
      event = EventContext.new(token, delivery, subject_issuers)
      unless @options.stream_verifications.nil?
        check = @options.stream_verifications.call(token.issuer)
        check&.call(event)
      end
      check_critical_subject_members(event)
      [token, event]
    end

    def check_critical_subject_members(event)
      return if @options.critical_subject_members.nil?

      critical = @options.critical_subject_members.call(event.event_token.issuer)
      return if critical.nil? || critical.empty?

      present = event.subject.member_names
      not_understood = critical.select { |member| present.include?(member) && !@understood.include?(member) }
      return if not_understood.empty?

      raise RejectedError.new(
        ErrorCode::INVALID_REQUEST,
        "The subject has the members #{not_understood.inspect} which the transmitter declared critical " \
        "and this receiver does not understand"
      )
    end

    # The claim under which the SET is handled: the one the store granted, or a granted claim of
    # no store. +nil+ if the SET was processed before; raises InProgressError if another instance
    # is handling it.
    def claim_of(token, issuer, delivery)
      return JtiClaim.new(state: JtiClaimState::GRANTED) if @dedup_store.nil?

      claim = store { @dedup_store.claim(token) }
      case claim.state
      when JtiClaimState::PROCESSED
        @logger.debug { "Skipping SET, it was processed before jti=#{token.jti} transmitter=#{issuer}" }
        @metrics.set_received(issuer, delivery, SetOutcome::DUPLICATE)
        nil
      when JtiClaimState::IN_PROGRESS
        @logger.debug do
          "Leaving SET for a redelivery, another instance is handling it jti=#{token.jti} transmitter=#{issuer}"
        end
        @metrics.set_received(issuer, delivery, SetOutcome::IN_PROGRESS)
        raise InProgressError
      else
        claim
      end
    end

    # Calls every handler, in order, on this thread, and returns how many failed and the name and
    # error of the first that did. Every handler runs, also after one failed: a failing handler
    # must not keep the others from reacting to the event.
    #
    # Nothing cancels a running handler: unlike a task of the Python port, which is shielded from
    # the cancellation of the request that delivered the SET, a thread is not interrupted when
    # the transmitter disconnects, so there is nothing to shield the handlers from.
    def run_handlers(event, token, issuer)
      failed = 0
      first = nil
      @lock.synchronize { @handlers }.each do |handler|
        handler.handle(event)
      rescue StandardError => e # a handler's failure is the processor's to report
        name = EasySsf.handler_name(handler)
        @logger.error do
          # by the type of what it raised, and without its backtrace: what a handler raises may
          # quote what it called. The exception stays the cause of the HandlingError, for an
          # application that wants it
          "An event handler failed: #{Uris.type_name(e)} " \
            "jti=#{token.jti} transmitter=#{issuer} handler=#{name}"
        end
        failed += 1
        first = [name, e] if first.nil?
      end
      [failed, first]
    end

    def forget(token, claim)
      store { @dedup_store.forget(token, claim) } unless @dedup_store.nil?
    end

    # Records the success of the handlers. The success is the new holder's to record and to
    # acknowledge once the claim was taken over, whether a renewal noticed or only +processed+
    # does: a claim may be lost between the last renewal and the record of the success.
    def record(token, claim, owned, issuer, delivery)
      return if @dedup_store.nil?

      recorded = owned ? store { @dedup_store.processed(token, claim) } : false
      # fail closed: only an explicit true acknowledges, a store that returns nothing does not
      return if recorded.equal?(true)

      @logger.warn do
        "Leaving SET for a redelivery, its claim was taken over by another instance while the handlers " \
          "ran; they outlived the dedup lease jti=#{token.jti} transmitter=#{issuer}"
      end
      @metrics.set_received(issuer, delivery, SetOutcome::IN_PROGRESS)
      raise InProgressError
    end

    # Calls the dedup store; its failure is a StoreError.
    def store
      yield
    rescue StandardError => e
      raise StoreError, e
    end

    def start_renewal(token, claim)
      interval = @options.claim_renewal
      renewal = ClaimRenewal.new(claim, @dedup_store, token, @logger)
      renewal.start(interval) unless @dedup_store.nil? || !claim.granted? || interval.nil? || interval <= 0
      renewal
    end

    # Renews a claim in a thread of its own while the handlers run. The thread belongs to one
    # call of Processor#process, which stops and joins it before the claim is recorded or
    # forgotten, so the claim is not renewed behind the back of +processed+ or +forget+.
    class ClaimRenewal
      def initialize(claim, dedup, token, logger)
        @claim = claim
        @owned = true
        @dedup = dedup
        @token = token
        @logger = logger
        @lock = Mutex.new
        @wake = ConditionVariable.new
        @stopped = false
        @thread = nil
      end

      # Starts renewing the claim every +interval+ seconds.
      def start(interval)
        @thread = Thread.new { run(interval) }
        @thread.name = "easyssf-claim-renewal"
        @thread.report_on_exception = false
        self
      end

      # Ends the renewal, waiting for a renewal under way, and returns the claim as last renewed
      # and whether it is still owned.
      def stop
        @lock.synchronize do
          @stopped = true
          @wake.broadcast
        end
        @thread&.join
        @thread = nil
        @lock.synchronize { [@claim, @owned] }
      end

      private

      def run(interval)
        while due?(interval)
          claim = @lock.synchronize { @claim }
          begin
            renewed = @dedup.renew(@token, claim) # outside the lock: the store may do I/O
          rescue StandardError => e # a failed renewal is tried again
            @logger.warn { "Could not renew the claim of a SET: #{Uris.type_name(e)} jti=#{@token.jti}" }
            next
          end
          if renewed.nil?
            @logger.warn do
              "The claim of a SET was taken over by another instance while its handlers ran jti=#{@token.jti}"
            end
            @lock.synchronize { @owned = false }
            return
          end
          @lock.synchronize { @claim = renewed }
        end
      end

      # Waits for the interval and tells whether a renewal is due: +false+ if the renewal was
      # stopped meanwhile.
      def due?(interval)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + interval
        @lock.synchronize do
          until @stopped
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            return true if remaining <= 0

            @wake.wait(@lock, remaining)
          end
        end
        false
      end
    end
    private_constant :ClaimRenewal
  end
end
