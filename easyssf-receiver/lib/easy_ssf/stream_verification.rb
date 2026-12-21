# frozen_string_literal: true

require "json"
require "securerandom"

module EasySsf
  # How long the answer to a verification request is waited for unless
  # StreamVerification#pending_state_lifetime says otherwise, in seconds: 5 minutes.
  DEFAULT_PENDING_STATE_LIFETIME = 5 * 60

  # How many verification requests are waited for at a time; with one more, the one that was sent
  # first is forgotten, as it is the least likely to be answered still.
  MAX_PENDING_VERIFICATION_STATES = 100

  # Validates stream verification events (SSF 1.0, section 8.1.4.1) and keeps track of the
  # verifications this receiver requested.
  #
  # A verification event has to be about the stream of the receiver: its +sub_id+ is an opaque
  # identifier with the identifier of the stream. If it echoes a state, that has to be a state the
  # receiver sent with a verification request that was not answered yet, or was answered a moment
  # ago: the SET that answered it is delivered again when a handler failed on it. An event without
  # state was initiated by the transmitter and is accepted.
  #
  # A verification request is waited for #pending_state_lifetime, 5 minutes by default, and at
  # most MAX_PENDING_VERIFICATION_STATES at a time. The states are kept in memory, so with several
  # instances the answer may arrive at another one than the instance that asked; that instance
  # must not reject the verification events that follow for good.
  #
  # Safe for concurrent use: the states are requested on one thread and answered on the threads
  # that process SETs.
  class StreamVerification
    # Rejects a verification event with a state when no verification request is pending.
    attr_accessor :reject_unrequested_state
    # How long the answer to a verification request is waited for, in seconds;
    # DEFAULT_PENDING_STATE_LIFETIME if +nil+ or not positive.
    attr_accessor :pending_state_lifetime
    # The clock the lifetime is measured by.
    attr_accessor :clock
    # Where accepted unrequested states are logged; EasySsf.logger if +nil+.
    attr_writer :logger

    # +stream_id_provider+ (or the block) tells the identifier of the stream, +nil+ as long as it
    # is not known, a ReceiverStream#stream_id for example; the subject of verification events is
    # not checked while it is unknown. Without one the stream is never known.
    #
    # +reject_unrequested_state+ rejects a verification event with a state when the receiver is
    # not waiting for the answer to a verification request. By default such an event is accepted,
    # since some transmitters add a state to the verification events they initiate themselves.
    # +pending_state_lifetime+ is how long the answer to a verification request is waited for, in
    # seconds, DEFAULT_PENDING_STATE_LIFETIME if +nil+ or not positive. Afterwards its state is
    # forgotten: a verification event that echoes it is treated like one with a state the receiver
    # did not ask for, and the request no longer makes the receiver reject events with another
    # state. +clock+ is the clock the lifetime is measured by, SYSTEM_CLOCK by default.
    # +logger+ is where accepted unrequested states are logged, EasySsf.logger by default.
    def initialize(stream_id_provider = nil, reject_unrequested_state: false, pending_state_lifetime: nil,
                   clock: nil, logger: nil, &block)
      stream_id_provider ||= block
      unless stream_id_provider.nil? || stream_id_provider.respond_to?(:call)
        raise ArgumentError, "the stream id provider responds to call, #{stream_id_provider.class.name} does not"
      end

      @stream_id = stream_id_provider
      @reject_unrequested_state = reject_unrequested_state
      @pending_state_lifetime = pending_state_lifetime
      @clock = clock.nil? ? SYSTEM_CLOCK : clock
      @logger = logger
      @mutex = Mutex.new
      # the states of the verification requests not answered yet, with when they expire
      @pending = {}
      # the states of the verification requests that were answered, with when they expire: the SET
      # that answered a request is delivered again when a handler failed on it, or as a duplicate,
      # and is not to be rejected for a state that was used up
      @answered = {}
    end

    # Where accepted unrequested states are logged.
    def logger
      @logger || EasySsf.logger
    end

    # Creates a state for a verification request and remembers it until the verification event
    # that echoes it arrived, or until the #pending_state_lifetime of the request is over.
    def new_state
      state = SecureRandom.hex(16)
      @mutex.synchronize do
        now = forget_expired
        make_room(@pending)
        @pending[state] = now + lifetime
      end
      state
    end

    # Asks the transmitter to send a verification event on the stream through +client+ (a
    # StreamClient); returns the state the verification event has to echo.
    #
    # Raises StreamError if the request failed; the state is forgotten then.
    def request_verification(client, stream_id)
      state = new_state
      requested = false
      begin
        client.request_verification(stream_id, state: state)
        requested = true
      ensure
        @mutex.synchronize { @pending.delete(state) } unless requested
      end
      state
    end

    # Whether a verification request was sent that has not been answered yet and is still waited
    # for.
    def pending?
      @mutex.synchronize do
        forget_expired
        !@pending.empty?
      end
    end

    # Validates the verification event of a SET, if it has one; +context+ is its EventContext.
    # The processor calls it for every SET of the transmitter.
    #
    # Raises RejectedError with +invalid_request+ if the event is about another stream, with
    # +invalid_state+ if it echoes a state that is not expected.
    def check(context)
      return unless context.has_event?(EventTypes::SSF_STREAM_VERIFICATION)

      expected = @stream_id&.call
      unless Claims.blank?(expected)
        # SSF 1.0 8.1.4.1: the sub_id of a verification event is opaque and names the stream
        subject_id = context.event_token.subject_id
        if Claims.string_member(subject_id, "format") != Format::OPAQUE ||
           Claims.string_member(subject_id, "id") != expected
          raise RejectedError.new(
            ErrorCode::INVALID_REQUEST, "The verification event is not about the stream of this receiver"
          )
        end
      end
      payload = context.event(EventTypes::SSF_STREAM_VERIFICATION) || {}
      state = Internal.string_of(payload["state"])
      return if state.nil? || state.empty?

      answered, waiting = @mutex.synchronize { [answers?(state), !@pending.empty?] }
      return if answered

      if waiting || @reject_unrequested_state
        raise RejectedError.new(
          ErrorCode::INVALID_STATE, "The state of the verification event is not the one this receiver sent"
        )
      end
      logger.debug { "Accepting a verification event with a state although no verification was requested" }
      nil
    end

    def inspect
      "#<#{self.class.name} pending=#{pending?}>"
    end

    private

    def lifetime
      lifetime = @pending_state_lifetime
      lifetime.nil? || lifetime <= 0 ? DEFAULT_PENDING_STATE_LIFETIME : lifetime
    end

    # Whether the state is the one of a verification request, pending or answered a moment ago:
    # the SET that answered a request may be delivered again. Called with the mutex held.
    def answers?(state)
      now = forget_expired
      if @pending.key?(state)
        @pending.delete(state)
        make_room(@answered)
        @answered[state] = now + lifetime
        return true
      end
      @answered.key?(state)
    end

    # Removes the states whose lifetime is over and returns the time. Called with the mutex held.
    def forget_expired
      now = @clock.call
      [@pending, @answered].each { |states| states.delete_if { |_, expiry| expiry <= now } }
      now
    end

    # Removes the states that expire first until there is room for one more.
    def make_room(states)
      states.delete(states.min_by { |state, expiry| [expiry, state] }.first) while
        states.size >= MAX_PENDING_VERIFICATION_STATES
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # A JSON value as text: a String as it is, +nil+ as +nil+, anything else as its JSON.
    def self.string_of(value)
      return value if value.nil? || value.is_a?(String)

      JSON.generate(value)
    end
  end
end
