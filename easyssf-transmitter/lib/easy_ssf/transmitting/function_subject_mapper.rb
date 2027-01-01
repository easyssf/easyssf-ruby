# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A SubjectMapper of two callables; what Transmitting.subject_mapper returns.
    class FunctionSubjectMapper < IdentitySubjectMapper
      # +to_receiver+ and +from_receiver+ are called with the context and the subject; without
      # +from_receiver+ a subject a receiver names is taken as it is.
      def initialize(to_receiver, from_receiver = nil)
        super()
        @to_receiver = to_receiver
        @from_receiver = from_receiver
        freeze
      end

      # Implements SubjectMapper.
      def to_receiver(context, subject)
        @to_receiver.call(context, subject)
      end

      # Implements SubjectMapper.
      def from_receiver(context, subject)
        @from_receiver.nil? ? subject : @from_receiver.call(context, subject)
      end
    end
  end
end
