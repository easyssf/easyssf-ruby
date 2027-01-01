# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # For whom something is mapped: the stream and its receiver, and the event it is about. A
    # SubjectMapper and an event mapper are handed one for every SET and read from it what their
    # answer depends on: the receiver, the OAuth 2.0 client it is, the event type. It also
    # carries the subject mapper itself, as #to_receiver: whatever else in an event names a
    # subject is mapped with it, and so comes out as the identifier the receiver finds in
    # +sub_id+. The port of +SsfEventMappingContext+ of the Java proof of concept.
    #
    # What the application says about who gets which event is given to the Transmitter as
    # callables, which compute and do not wait:
    #
    # An *event mapper* (+event_mapper:+) says what the payload of an event is for a receiver: a
    # member that names a subject and has to name it as the receiver knows it, or a member one
    # receiver gets and another does not. It is called with the context and the payload as the
    # application published it, which it must not change, and returns the payload for that
    # receiver, which may be empty; +nil+ if the receiver is not to get the event, and the
    # stream gets no SET then. It is not asked for the events about a stream itself.
    #
    # A *stream event filter* (+event_filter:+) decides whether an event about a subject is one
    # for a stream at all, given the Stream, the event type as URI and the subject of the event.
    # SSF 1.0 leaves to the transmitter which subjects are "appropriate for the stream" (section
    # 7.1), and only the application knows. A stream it refuses does not get the event, whatever
    # its receiver registered.
    #
    # A *subject matcher* (+subject_matcher:+) says which subjects a receiver may have added to
    # or removed from its stream that stand for the subject of an event, besides that subject
    # itself: a group for its members, a tenant for its users, a trust domain for its workloads.
    # It is called with the subject and names the subjects (an Array), and the transmitter asks
    # its subject store for them as it does for the subject of the event.
    class MappingContext
      # The Stream something is mapped for.
      attr_reader :stream
      # The type of the event that is mapped, as a URI; +nil+ when a receiver names a subject to
      # add to or remove from its stream, which is about no event.
      attr_reader :event_type
      # The subject of the event as the application published it; +nil+ outside of an event.
      attr_reader :subject
      # What the transmitter knows of the receiver, a ReceiverRegistration with the attributes
      # the application keeps with it; +nil+ for a receiver that is not registered.
      attr_reader :registration

      # +stream+ is the stream, +event_type+ the type of the event, +subject+ its subject,
      # +registration+ the one of the receiver, +mapper+ the subject mapper of the transmitter.
      def initialize(stream, event_type, subject, registration, mapper)
        @stream = stream
        @event_type = event_type
        @subject = subject
        @registration = registration
        @mapper = mapper
        freeze
      end

      # The name of the receiver of the stream.
      def receiver
        @stream.receiver
      end

      # The OAuth 2.0 client the receiver is, +nil+ for a receiver that is not registered or has
      # no client. An identity provider that gives its clients pairwise subject identifiers
      # (OpenID Connect Core 1.0, section 8.1) computes the identifier of a SET for this client,
      # so that the receiver finds in its SETs the +sub+ of its ID tokens.
      def client_id
        @registration&.client_id
      end

      # Maps another subject than the one of the event for the receiver, with the subject mapper
      # of the transmitter: a subject inside the payload of an event. +nil+ or empty if the
      # receiver is not to hear about that subject.
      def to_receiver(other)
        @mapper.to_receiver(self, other)
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} stream=#{@stream.stream_id.inspect} receiver=#{receiver.inspect} " \
          "event_type=#{@event_type.inspect}>"
      end
    end

    # An event mapper that asks each of the given ones with what the one before made of the
    # payload; a receiver that one of them keeps an event from does not get it, and the next is
    # not asked then.
    def self.chain_event_mappers(*mappers)
      lambda do |context, payload|
        mappers.flatten.reduce(payload) { |current, mapper| current.nil? ? (break nil) : mapper.call(context, current) }
      end
    end
  end
end
