# frozen_string_literal: true

module EasySsf
  # The status of an event stream (SSF 1.0, section 8.1.2).
  #
  # +stream_id+:: the identifier of the stream.
  # +status+:: +enabled+, +paused+ or +disabled+; text, so that a receiver can tell what its
  #            transmitter said also when it is none of the three, see state.
  # +reason+:: why the stream has that status, +nil+ if the transmitter gave none.
  StreamStatus = Data.define(:stream_id, :status, :reason) do
    # The status a response of the status endpoint says (SSF 1.0, section 8.1.2.1). Each member
    # is read if it is a non-blank String and is +nil+ otherwise; nothing is checked, a status
    # that is none of the specification included. +nil+ for no members.
    def self.from_claims(claims)
      return nil if claims.nil?

      new(stream_id: Claims.string_member(claims, "stream_id"), status: Claims.string_member(claims, "status"),
          reason: Claims.string_member(claims, "reason"))
    end

    def initialize(stream_id:, status:, reason: nil)
      super(stream_id: stream_id, status: status.is_a?(StreamState) ? status.value : status,
            reason: Claims.blank?(reason) ? nil : reason)
    end

    # The status as the members of a response of the status endpoint: +stream_id+ and +status+,
    # and +reason+ if there is one.
    def claims
      claims = { "stream_id" => stream_id, "status" => status }
      claims["reason"] = reason unless reason.nil?
      claims
    end

    # The status as one of the values of SSF 1.0, a StreamState; +nil+ if it is none of them.
    def state
      StreamState.from_value(status)
    end

    # Whether the stream delivers events.
    def enabled?
      state.equal?(StreamState::ENABLED)
    end

    # Whether the stream holds events back.
    def paused?
      state.equal?(StreamState::PAUSED)
    end

    # Whether the stream delivers no events and drops them.
    def disabled?
      state.equal?(StreamState::DISABLED)
    end
  end
end
