# frozen_string_literal: true

# What the receiver records about its work: the Metrics protocol under the Java names, the
# outcomes of a received SET, and NoopMetrics that records nothing.
module EasySsf
  # What happened to a received SET, the tag of the <tt>easyssf.receiver.sets</tt> metric.
  module SetOutcome
    # The SET was verified and handled.
    HANDLED = "handled"
    # The SET was processed before and has been skipped.
    DUPLICATE = "duplicate"
    # The SET is being handled by another instance and has been left for a redelivery.
    IN_PROGRESS = "in-progress"
    # The SET was rejected.
    INVALID = "invalid"
    # The SET could not be verified because the transmitter was unavailable.
    UNAVAILABLE = "unavailable"
    # A handler failed, the SET is expected to be delivered again.
    FAILED = "failed"
    # A push request did not carry the expected authorization.
    UNAUTHENTICATED = "unauthenticated"
  end

  # Records what the receiver does, under the Java names: <tt>easyssf.receiver.sets</tt> (a
  # counter of received SETs by transmitter, delivery and outcome),
  # <tt>easyssf.receiver.events</tt> (a counter of handled events by transmitter, event type and
  # delivery), <tt>easyssf.receiver.poll</tt> (a histogram of the duration of poll requests by
  # transmitter and outcome) and <tt>easyssf.receiver.poll.pending-acks</tt> (a gauge of the
  # acknowledgements a poller owes).
  #
  # Implement it over OpenTelemetry or Prometheus, subclassing NoopMetrics for the methods you do
  # not record. The methods only record, they never wait, and are called from several threads.
  module Metrics
    # Counts a received SET by transmitter (+nil+ if unknown), delivery (a DeliveryMethod) and
    # SetOutcome.
    def set_received(transmitter, delivery, outcome)
      raise NotImplementedError, "#{self.class.name} does not implement set_received"
    end

    # Counts a handled event by transmitter, event type URI and delivery (a DeliveryMethod).
    def event_handled(transmitter, event_type, delivery)
      raise NotImplementedError, "#{self.class.name} does not implement event_handled"
    end

    # Records a poll request to the transmitter, its duration in seconds and whether the
    # transmitter answered it.
    def poll_completed(transmitter, duration, success)
      raise NotImplementedError, "#{self.class.name} does not implement poll_completed"
    end

    # Records the number of acknowledgements and error reports a poller owes its transmitter, for
    # a gauge.
    def pending_acks_changed(transmitter, pending_acks)
      raise NotImplementedError, "#{self.class.name} does not implement pending_acks_changed"
    end
  end

  # Records nothing. Subclass it in a Metrics implementation to record only some of the metrics.
  class NoopMetrics
    include Metrics

    # Records nothing.
    def set_received(transmitter, delivery, outcome); end

    # Records nothing.
    def event_handled(transmitter, event_type, delivery); end

    # Records nothing.
    def poll_completed(transmitter, duration, success); end

    # Records nothing.
    def pending_acks_changed(transmitter, pending_acks); end
  end
end
