# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Every receiver knows a subject as the application does. Subclass it for a mapper that
    # leaves one direction as it is.
    class IdentitySubjectMapper
      include SubjectMapper

      # The subject as it is.
      def to_receiver(_context, subject)
        subject
      end

      # The subject as it is.
      def from_receiver(_context, subject)
        subject
      end
    end
  end
end
