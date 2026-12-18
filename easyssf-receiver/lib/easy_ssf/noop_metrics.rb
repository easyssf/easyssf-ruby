# frozen_string_literal: true

module EasySsf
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
