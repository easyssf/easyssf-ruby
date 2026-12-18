# frozen_string_literal: true

module EasySsf
  # The base of every error the receiver raises. Callers rescue classes, never match messages. A
  # RejectedError says the SET is invalid and carries the RFC 8935 error code, a
  # TransmitterUnavailableError is temporary, the others say what kept a verified SET from being
  # handled.
  class Error < StandardError
    # The first error of the given class in the chain of causes of +error+ (the error itself
    # included), +nil+ if there is none.
    def self.find(error, klass)
      seen = {}.compare_by_identity
      current = error
      while current.is_a?(::Exception) && !seen.key?(current)
        return current if current.is_a?(klass)

        seen[current] = true
        current = current.cause
      end
      nil
    end

    # The error of this class in the given error or its chain of causes, +nil+ if there is none:
    # <tt>RejectedError.of(error)</tt> tells whether the SET was rejected.
    def self.of(error)
      Error.find(error, self)
    end

    # The underlying error: the one given to the constructor, or the one that was being handled
    # when this error was raised.
    def cause
      @cause || super
    end
  end
end
