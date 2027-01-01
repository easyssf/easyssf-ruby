# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Is told what a transmitter does, to count and time it, under the names of
    # +SsfTransmitterMetrics+ of the Java proof of concept. Implement it over OpenTelemetry or
    # Prometheus, subclassing NoopTransmitterMetrics for the methods you do not record. The
    # methods only record, they never wait.
    #
    # A transmitter is named by its issuer and a receiver by its name, which become labels: the
    # number of series grows with the number of receivers.
    module TransmitterMetrics
      # A transmitter started: its outbox (an OutboxStore) can be looked at from now on, for a
      # gauge.
      def transmitter_started(issuer, outbox); end

      # A transmitter was stopped.
      def transmitter_stopped(issuer); end

      # A SET was made for a stream and queued; +delivery_method+ is +push+ or +poll+,
      # +event_type+ the URI.
      def event_queued(issuer, receiver, delivery_method, event_type); end

      # A stream did not get an event that was published, for a SuppressReason.
      def event_suppressed(issuer, receiver, reason); end

      # A SET was pushed, or found to have nowhere to go: a PushMetricOutcome and how long the
      # receiver took to answer, in seconds.
      def pushed(issuer, receiver, outcome, duration); end

      # A SET was given up; +cause+ is the value of a DeadLetterCause.
      def dead_lettered(issuer, receiver, delivery_method, cause); end

      # A poll request was answered (RFC 8936): how many SETs the response carried, how many the
      # request acknowledged and how many it reported an error for.
      def polled(issuer, receiver, served, acknowledged, rejected); end

      # A verification event was queued for a stream (SSF 1.0, section 8.1.4).
      def verification_requested(issuer, receiver); end

      # A verification request of a receiver was refused with 429: it came sooner after the one
      # before than +min_verification_interval+ allows (SSF 1.0, section 8.1.4.2). Many of them
      # tell of a receiver that asks in a loop.
      def verification_refused(issuer, receiver); end
    end
  end
end
