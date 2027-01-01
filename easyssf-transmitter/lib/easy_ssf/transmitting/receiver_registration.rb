# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What a transmitter knows of a receiver. A receiver need not be registered: one that is not
    # gets what the transmitter offers to everybody. A registration limits and describes one
    # receiver of one transmitter; what is +nil+ is as the transmitter has it for all. The port
    # of +SsfReceiverRegistration+ of the Java proof of concept. Immutable.
    #
    # +name+:: the name of the receiver, unique for one transmitter: what its streams belong to.
    # +client_id+:: the OAuth 2.0 client the receiver is. What authenticates a request finds the
    #               registration from the client of an access token.
    # +description+:: what the receiver is, for whoever operates the transmitter.
    # +audience+:: the +aud+ of its SETs.
    # +events+:: the event types it may get, out of the ones the transmitter supports: the
    #            +events_supported+ of its streams. By alias or URI, and the name of an event
    #            family for all its event types.
    # +delivery_methods+:: the delivery methods it may ask for.
    # +access+:: the most it may do, whatever its credentials allow, a ReceiverAccess.
    # +push_endpoint_patterns+:: where the transmitter may push its SETs: exact URLs, or URLs
    #                            with <tt>*</tt> (PushEndpointPolicy.validate_patterns). Without
    #                            them the transmitter pushes wherever the receiver says and its
    #                            policy allows.
    # +min_verification_interval+:: how long it has to wait between two verification requests,
    #                               in seconds; zero for no limit.
    # +inactivity_timeout+:: how long it may stay away before the transmitter acts on its stream,
    #                        in seconds; zero for never.
    # +default_stream_status+:: the status a stream of it has when it was created, a StreamState,
    #                           enabled if +nil+: +PAUSED+ where a new stream is looked at before
    #                           it is delivered to and what is published meanwhile is to be kept,
    #                           +DISABLED+ where it is not (SSF 1.0, section 8.1.2).
    # +verify_stream_after_creation+:: whether a stream of it gets a verification event when it
    #                                  was created, which nobody asked for and which has no
    #                                  +state+ (section 8.1.4). Some receivers wait for that
    #                                  event before they take a stream as working, Apple Business
    #                                  Manager among them.
    # +verification_regardless_of_status+:: whether a verification event is sent to its paused
    #                                       and its disabled stream too, as Keycloak does, going
    #                                       by section 8.1.4, which lets a transmitter send one
    #                                       at any time. By default a verification event follows
    #                                       the status of the stream like any other event, as
    #                                       section 8.1.2 says and the conformance suite tests.
    # +attributes+:: what the application keeps with it; the transmitter does not look at it.
    # +trace_propagation+:: whether its pushes carry the trace context of the transmitter
    #                       (+traceparent+), which is agreed with a receiver: by default a
    #                       receiver is told nothing of a trace.
    # +profile+:: the version of the protocol the receiver speaks, a Profile. A receiver of the
    #             drafts (Profile::SSE_CAEP) names the delivery methods as the drafts did and
    #             gets its SETs in their shape, from a transmitter that speaks the drafts
    #             (<tt>Settings#profiles</tt>); from any other it gets what every receiver gets.
    ReceiverRegistration = Data.define(
      :name, :client_id, :description, :audience, :events, :delivery_methods, :access, :push_endpoint_patterns,
      :min_verification_interval, :inactivity_timeout, :default_stream_status, :verify_stream_after_creation,
      :verification_regardless_of_status, :attributes, :trace_propagation, :profile
    ) do
      # Raises ArgumentError if the name is empty, an event type is none, or a push endpoint
      # pattern is none.
      def initialize(name:, client_id: nil, description: nil, audience: nil, events: nil, delivery_methods: nil,
                     access: nil, push_endpoint_patterns: [], min_verification_interval: nil, inactivity_timeout: nil,
                     default_stream_status: nil, verify_stream_after_creation: nil,
                     verification_regardless_of_status: false, attributes: {}, trace_propagation: false,
                     profile: Profile::SSF_1_0)
        raise ArgumentError, "a receiver needs a name" if Claims.blank?(name)

        patterns = push_endpoint_patterns.to_a.dup.freeze
        PushEndpointPolicy.validate_patterns(patterns)
        super(
          name: name, client_id: Claims.blank?(client_id) ? nil : client_id, description: description,
          audience: audience.nil? ? nil : audience.to_a.dup.freeze,
          # an alias, a URI, or the name of an event family for all its event types
          events: events.nil? ? nil : EventTypes.resolve_all(events).freeze,
          delivery_methods: delivery_methods&.map { |method| DeliveryMethod.of(method) }&.freeze,
          access: access.nil? ? nil : ReceiverAccess.of(access), push_endpoint_patterns: patterns,
          min_verification_interval: min_verification_interval, inactivity_timeout: inactivity_timeout,
          default_stream_status: default_stream_status.nil? ? nil : StreamState.of(default_stream_status),
          verify_stream_after_creation: verify_stream_after_creation,
          verification_regardless_of_status: verification_regardless_of_status ? true : false,
          attributes: attributes.to_h.dup.freeze, trace_propagation: trace_propagation ? true : false,
          profile: Profile.of(profile)
        )
      end

      # Whether the URL fits the patterns of the registration; any URL if it has none. A URL
      # whose path names another place than it looks like fits no pattern: <tt>/ssf/../admin</tt>
      # would fit <tt>/ssf/*</tt>.
      def may_be_pushed_to?(endpoint_url)
        push_endpoint_patterns.empty? || PushEndpointPolicy.matches_pattern?(push_endpoint_patterns, endpoint_url)
      end
    end
  end
end
