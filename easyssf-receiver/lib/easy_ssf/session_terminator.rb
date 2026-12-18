# frozen_string_literal: true

module EasySsf
  # Terminates the local sessions of a subject. Implement it over the session store of the
  # application; EasySsf.subject_matches? tells which sessions belong to the subject. Anything
  # that responds to +call+ is a terminator too: see EasySsf.as_session_terminator.
  #
  # The module documents the duck type; an implementation has to be safe for concurrent use.
  module SessionTerminator
    # Terminates the sessions that belong to the given Subject: the session with the subject's
    # session identifier if it has one, otherwise all sessions of its user. Returns the number of
    # terminated sessions.
    def terminate_sessions(subject)
      raise NotImplementedError, "#{self.class.name} does not implement terminate_sessions(subject)"
    end
  end

  class << self
    # The given terminator as a SessionTerminator: an object with a +terminate_sessions+ method
    # as it is, anything else that responds to +call+ (a Proc, a Method, an object) wrapped in a
    # SessionTerminatorFunc.
    #
    # Raises ArgumentError for anything else.
    def as_session_terminator(terminator)
      return terminator if terminator.respond_to?(:terminate_sessions)
      return SessionTerminatorFunc.new(terminator) if terminator.respond_to?(:call)

      raise ArgumentError,
            "a session terminator is an object with a terminate_sessions method or something that " \
            "responds to call, not #{terminator.class.name}"
    end
  end
end
