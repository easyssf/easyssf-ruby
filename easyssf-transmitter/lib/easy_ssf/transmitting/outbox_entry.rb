# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A signed SET for a stream, as the outbox keeps it. Immutable: +with+ gives another one.
    #
    # +issuer+, +stream_id+, +jti+:: what the entry is found by.
    # +encoded_set+:: the signed SET.
    # +push+:: whether the SET is pushed; polled otherwise. As its stream was when it was queued.
    # +queued_at+:: when it was queued, a Time.
    # +generation+:: the generation of the stream its publisher read, see Stream.
    # +about_stream+:: whether the SET is about the stream itself, the stream updated event: it
    #                  goes out whatever the status of the stream is, and is not held to the
    #                  generation.
    # +status+:: an EntryStatus.
    # +attempts+:: how many pushes failed.
    # +next_attempt_at+:: when it is pushed next, at once if +nil+.
    # +last_error+:: what the last push failed with, +nil+ if none did. Never text of the
    #                receiver or of an HTTP client: a code that is known, or the class of an error.
    # +settled_at+:: when it was delivered or given up.
    # +cause+:: why it was given up, a DeadLetterCause.
    # +receiver+:: the name of the receiver its stream belonged to when it was queued.
    # +event_type+:: the event type of the SET, as URI.
    # +sequence+:: the order it was queued in.
    OutboxEntry = Data.define(
      :issuer, :stream_id, :jti, :encoded_set, :push, :queued_at, :generation, :about_stream, :status, :attempts,
      :next_attempt_at, :last_error, :settled_at, :cause, :receiver, :event_type, :sequence
    ) do
      def initialize(issuer:, stream_id:, jti:, encoded_set:, push:, queued_at:, generation: 0, about_stream: false,
                     status: EntryStatus::PENDING, attempts: 0, next_attempt_at: nil, last_error: nil,
                     settled_at: nil, cause: nil, receiver: nil, event_type: nil, sequence: 0)
        super
      end

      # The SET is not for a log.
      def inspect
        "#<#{self.class.name} stream=#{stream_id.inspect} jti=#{jti.inspect} #{push ? "push" : "poll"} " \
          "status=#{status} attempts=#{attempts}>"
      end
    end
  end
end
