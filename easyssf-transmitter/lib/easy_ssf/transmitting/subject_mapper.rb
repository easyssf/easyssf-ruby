# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # Says how a receiver knows a subject. An application publishes an event about a subject as
    # it knows it itself; by default every receiver gets that subject as it is. An application
    # whose receivers know its subjects by other identifiers plugs this in: pairwise identifiers,
    # an identifier in another format, or nothing at all for a receiver that has no business
    # with the subject. The port of +SsfSubjectMapper+ of the Java proof of concept.
    #
    # The two directions have to fit: #to_receiver gives the subject identifier of a SET for a
    # stream, and #from_receiver takes a subject a receiver names when it adds or removes one
    # (SSF 1.0, section 8.1.3) back to the one the application publishes. They compute, they do
    # not wait. A duck type; IdentitySubjectMapper is the default, Transmitting.subject_mapper
    # makes one of two callables.
    module SubjectMapper
      # The subject identifier a receiver gets for a subject of the application: the +sub_id+ of
      # a SET (SSF 1.0, section 4.1.2). +nil+ or empty if the receiver is not to hear about this
      # subject; for the subject of an event the stream gets no SET then. +context+ is a
      # MappingContext.
      def to_receiver(context, subject)
        raise NotImplementedError, "#{self.class.name} does not implement to_receiver(context, subject)"
      end

      # The subject as the application publishes it, for a subject a receiver names when it adds
      # one to its stream or removes one from it. +nil+ or empty if the receiver names a subject
      # that is none of its own, which is answered with 404. The context is about no event: its
      # +event_type+ and its +subject+ are +nil+.
      def from_receiver(context, subject)
        raise NotImplementedError, "#{self.class.name} does not implement from_receiver(context, subject)"
      end
    end

    # A SubjectMapper of two callables, each taking the context and the subject; a subject a
    # receiver names is taken as it is without +from_receiver+.
    def self.subject_mapper(to_receiver, from_receiver = nil)
      FunctionSubjectMapper.new(to_receiver, from_receiver)
    end
  end
end
