# frozen_string_literal: true

module EasySsf
  # Logs an event with its subject and does nothing else itself: the action +log+, to see what a
  # transmitter sends before acting on it. It applies in any application, one that has no
  # sessions as well, a resource server for instance. Other handlers still see the event: a
  # resource server revokes tokens on a session revoked event whatever this action is mapped to.
  # A subclass says what is logged of a subject with describe, to leave out an identifier that
  # is not to reach a log for instance. The port of +SsfLoggingEventAction+ of the Java library.
  class LoggingEventAction
    include EventAction

    # +logger+ is where the event is logged, EasySsf.logger by default.
    def initialize(logger: nil)
      @logger = logger
    end

    # +log+.
    def name
      LOG
    end

    # Logs the event.
    def apply(event, context)
      event_name = EventTypes.alias_of(event.event_type)
      token = context.event_token
      (@logger || EasySsf.logger).info do
        "#{event_name} event of SET #{token.jti} about #{describe(context.subject_for(event.event_type))}: " \
          "logged by the action '#{LOG}' event=#{event_name} jti=#{token.jti} transmitter=#{token.issuer}"
      end
      nil
    end

    # What the log says of the subject of an event: its session, else its user, else its opaque
    # id; the text that follows "about" in the log message.
    def describe(subject)
      subject.empty? ? "no subject" : EasySsf.describe_subject(subject)
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name}>"
    end
  end
end
