# frozen_string_literal: true

module EasySsf
  # Terminates the local sessions of a subject. Implement it over the session store of the
  # application; EasySsf.subject_matches_within? tells which sessions belong to the subject. Anything
  # that responds to +call+ is a terminator too: see EasySsf.as_session_terminator.
  #
  # The module documents the duck type; an implementation has to be safe for concurrent use.
  module SessionTerminator
    # Terminates the sessions that belong to the given Subject among those of users of the given
    # issuers: the session with the subject's session identifier if it has one, otherwise all
    # sessions of its user. Returns the number of terminated sessions.
    #
    # +issuers+ are the issuers the transmitter of the event is responsible for
    # (EventContext#subject_issuers). Where sessions of users of several issuers exist, of several
    # identity providers or tenants, only sessions of these issuers may be terminated: a subject
    # that names no issuer, an email address or a session identifier for instance, otherwise ends
    # the sessions of a user of another issuer as well. EasySsf.subject_matches_within? matches
    # within issuers.
    def terminate_sessions(subject, issuers)
      raise NotImplementedError, "#{self.class.name} does not implement terminate_sessions(subject, issuers)"
    end
  end

  # Private helpers of the receiver, not API.
  module Internal
    class << self
      # Refuses a terminator that takes the subject only, as one written for easyssf 0.8 does: it
      # would fail with the first event or, a Proc that drops the arguments it does not name,
      # match subjects without issuer across issuers. +callable+ is a Proc or a Method.
      #
      # Raises ArgumentError.
      def check_takes_issuers(callable)
        kinds = callable.parameters.map(&:first)
        positional = kinds.count { |kind| %i[req opt].include?(kind) }
        return if kinds.count(:req) <= 2 && (positional >= 2 || kinds.include?(:rest))

        raise ArgumentError,
              "a session terminator takes the subject and the issuers the transmitter is responsible for, " \
              "terminate_sessions(subject, issuers), not #{kinds.count(:req)} to #{positional} arguments"
      end

      # The Proc or Method behind something that responds to +call+, +nil+ if it cannot be told
      # (an object that answers +call+ through +method_missing+ is taken at its word).
      def callable_method(callable)
        return callable if callable.is_a?(Proc) || callable.is_a?(Method)

        callable.method(:call)
      rescue NameError
        nil
      end
    end
  end

  class << self
    # The given terminator as a SessionTerminator: an object with a +terminate_sessions+ method
    # as it is, anything else that responds to +call+ (a Proc, a Method, an object) wrapped in a
    # SessionTerminatorFunc.
    #
    # Raises ArgumentError for anything else, and for a terminator that does not take the issuers,
    # as one written for easyssf 0.8 does, which took the subject only.
    def as_session_terminator(terminator)
      if terminator.respond_to?(:terminate_sessions)
        method = begin
          terminator.method(:terminate_sessions)
        rescue NameError
          nil
        end
        Internal.check_takes_issuers(method) unless method.nil?
        return terminator
      end
      return SessionTerminatorFunc.new(terminator) if terminator.respond_to?(:call)

      raise ArgumentError,
            "a session terminator is an object with a terminate_sessions method or something that " \
            "responds to call, not #{terminator.class.name}"
    end
  end
end
