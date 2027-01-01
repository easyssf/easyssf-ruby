# frozen_string_literal: true

module EasySsf
  # What a receiver demands of a SET beyond what makes it a valid SET of its transmitter: that
  # its events are not older than their kind may be, that an event type comes with the members a
  # profile requires, anything the application decides by the event type, the event family or
  # the transmitter.
  #
  # A policy is asked about every SET once its signature and claims are verified, and a SET a
  # policy refuses is answered like one that is not valid: it is not handled, not recorded as
  # processed, and a transmitter that pushes it is told the error (RFC 8935, section 2.4).
  # MaxAgePolicy is the policy of the library for the age of a SET. The port of +SsfSetPolicy+ of
  # the Java library.
  #
  # A duck type: anything that responds to +check+ is a policy, and so is anything that responds
  # to +call+ (a Proc), which is called with the token.
  module SetPolicy
    # Checks a SET that was verified, an EventToken.
    #
    # Raises RejectedError if the SET is refused, with one of the error codes of RFC 8935,
    # section 2.4; +invalid_request+ where no other fits.
    def check(token)
      raise NotImplementedError, "#{self.class.name} does not implement check"
    end
  end

  # Asks the policies about a verified SET, in order; the first that refuses it raises its
  # RejectedError.
  def self.check_policies(token, policies)
    policies.each { |policy| policy.respond_to?(:check) ? policy.check(token) : policy.call(token) }
    nil
  end
end
