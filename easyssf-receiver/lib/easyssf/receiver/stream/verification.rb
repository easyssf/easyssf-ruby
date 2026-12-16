# frozen_string_literal: true

require "json"
require "securerandom"

module EasySsf
  # Validates stream verification events (SSF 1.0, section 8.1.4.1) and keeps track of the
  # verifications this receiver requested.
  #
  # A verification event has to be about the stream of the receiver: its +sub_id+ is an opaque
  # identifier with the identifier of the stream. If it echoes a state, that has to be a state the
  # receiver sent with a verification request that was not answered yet. An event without state
  # was initiated by the transmitter and is accepted.
  #
  # Safe for concurrent use: the states are requested on one thread and answered on the threads
  # that process SETs.
  class StreamVerification
    # Rejects a verification event with a state when no verification request is pending.
    attr_accessor :reject_unrequested_state
    # Where accepted unrequested states are logged; EasySsf.logger if +nil+.
    attr_writer :logger

    # +stream_id_provider+ (or the block) tells the identifier of the stream, +nil+ as long as it
    # is not known, a ReceiverStream#stream_id for example; the subject of verification events is
    # not checked while it is unknown. Without one the stream is never known.
    #
    # +reject_unrequested_state+ rejects a verification event with a state when the receiver is
    # not waiting for the answer to a verification request. By default such an event is accepted,
    # since some transmitters add a state to the verification events they initiate themselves.
    # +logger+ is where accepted unrequested states are logged, EasySsf.logger by default.
    def initialize(stream_id_provider = nil, reject_unrequested_state: false, logger: nil, &block)
      stream_id_provider ||= block
      unless stream_id_provider.nil? || stream_id_provider.respond_to?(:call)
        raise ArgumentError, "the stream id provider responds to call, #{stream_id_provider.class.name} does not"
      end

      @stream_id = stream_id_provider
      @reject_unrequested_state = reject_unrequested_state
      @logger = logger
      @mutex = Mutex.new
      @pending = {}
    end

    # Where accepted unrequested states are logged.
    def logger
      @logger || EasySsf.logger
    end

    # Creates a state for a verification request and remembers it until the verification event
    # that echoes it arrived.
    def new_state
      state = SecureRandom.hex(16)
      @mutex.synchronize { @pending[state] = true }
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

    # Whether a verification request was sent that has not been answered yet.
    def pending?
      @mutex.synchronize { !@pending.empty? }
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

      answered, waiting = @mutex.synchronize { [!@pending.delete(state).nil?, !@pending.empty?] }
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
