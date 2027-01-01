# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A stream as the transmitter keeps it: what its receiver asked for and what became of it.
    # Immutable: +with+ gives another one.
    #
    # +issuer+:: the transmitter it is a stream of.
    # +stream_id+:: its identifier, unique for the issuer.
    # +receiver+:: the name of the receiver it belongs to.
    # +request+:: what the receiver asked for (a StreamRequest), with the +Authorization+ header
    #             of its pushes.
    # +events_delivered+:: the event type URIs the stream delivers.
    # +created_at+:: when it was created, a Time.
    # +status+:: +enabled+, +paused+ or +disabled+ (SSF 1.0, section 8.1.2).
    # +reason+:: why it has that status, +nil+ if nobody said.
    # +generation+:: how often the stream was disabled. A SET is queued with the generation of
    #                the stream its publisher read, and one of an earlier generation is dropped
    #                instead of delivered: a disabled stream keeps nothing for later.
    # +last_verification_at+:: when its receiver last asked for a verification.
    # +last_activity_at+:: when its receiver was last seen, noted where the transmitter has an
    #                      inactivity timeout.
    # +attributes+:: attributes of the application.
    Stream = Data.define(:issuer, :stream_id, :receiver, :request, :events_delivered, :created_at, :status, :reason,
                         :generation, :last_verification_at, :last_activity_at, :attributes) do
      def initialize(issuer:, stream_id:, receiver:, request:, events_delivered:, created_at:,
                     status: StreamState::ENABLED.value, reason: nil, generation: 0, last_verification_at: nil,
                     last_activity_at: nil, attributes: {})
        super(issuer: issuer, stream_id: stream_id, receiver: receiver, request: request,
              events_delivered: events_delivered.to_a.dup.freeze, created_at: created_at,
              status: status.is_a?(StreamState) ? status.value : status, reason: Claims.blank?(reason) ? nil : reason,
              generation: generation, last_verification_at: last_verification_at,
              last_activity_at: last_activity_at, attributes: attributes.to_h.dup.freeze)
      end

      # The status as one of the three values, a StreamState.
      def state
        StreamState.from_value(status)
      end

      # Whether the transmitter pushes its SETs.
      def push?
        request.delivery&.push? == true
      end
    end
  end
end
