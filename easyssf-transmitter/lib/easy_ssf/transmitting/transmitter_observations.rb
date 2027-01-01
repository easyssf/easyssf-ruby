# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Lets a tracer follow an event through a transmitter: from where the application publishes
    # it, over the SET that is queued for each stream, to the push that delivers that SET, which
    # may happen later. The port of +SsfTransmitterObservations+ of the Java proof of concept,
    # with blocks where Java wraps an action and Python has context managers: every method runs
    # the block it is given, once, and returns what the block returns. What the work raises
    # passes through.
    #
    # It knows no tracing library: an integration that traces with OpenTelemetry implements
    # #publish, #queued and #push with spans of kind internal, producer and consumer. What links
    # a push to its publication is a small Hash a tracer hands out when a SET is queued and gets
    # back when it is pushed: the headers of W3C Trace Context, +traceparent+ and +tracestate+,
    # for most tracers. The transmitter keeps it with the SET in its outbox and does not look
    # into it.
    #
    # A receiver is told nothing of a trace, unless its registration says that its pushes carry
    # the trace context (<tt>ReceiverRegistration#trace_propagation</tt>): then the request of a
    # push gets the headers #sending hands out. NoopTransmitterObservations observes nothing.
    module TransmitterObservations
      # Observes the publication of an event, by the issuer of the transmitter and the event type
      # as a URI: finding its streams, and signing and queueing a SET for each. Not a push, which
      # follows by itself.
      def publish(_issuer, _event_type)
        yield
      end

      # A SET (a QueuedSet) is queued, inside #publish if the event was published by the
      # application: a SET about a stream itself, such as a verification event, is queued
      # without. It yields what a push of the SET is linked to this moment by, which is kept with
      # the SET: a Hash that is empty if nothing is traced, names and values short Strings, as
      # HTTP headers are.
      def queued(_queued_set)
        yield({})
      end

      # Observes one push of a SET, with what #queued handed out for the SET, empty if nothing.
      # It yields a PushObservation, in which the transmitter names what became of the push.
      def push(_queued_set, _carried)
        yield PushObservation.new
      end

      # Observes the request of a push to a receiver that continues the trace of the transmitter:
      # called inside #push, and only where the registration of the receiver says that its pushes
      # carry the trace context. It yields the headers of the request: the trace context as the
      # receiver reads it, +traceparent+ and +tracestate+ for most tracers; empty if nothing is
      # traced. (+send+ in the other ports, which is Object#send here.)
      def sending(_queued_set)
        yield({})
      end
    end
  end
end
