# frozen_string_literal: true

module EasySsf
  # A Verifier around another that asks policies about every SET the other verified; what
  # EasySsf.with_policies returns. It passes KnowsIssuer on.
  class PolicyVerifier
    include Verifier
    include KnowsIssuer

    # The verifier that verifies the SETs.
    attr_reader :verifier
    # What is demanded of a verified SET, in the order they are asked; a frozen Array.
    attr_reader :policies

    # +verifier+ verifies the SETs, +policies+ is what is demanded of a verified SET, in the
    # order they are asked.
    def initialize(verifier, policies)
      @verifier = verifier
      @policies = policies.to_a.dup.freeze
      freeze
    end

    # Implements KnowsIssuer as the verifier inside does, +false+ if it does not.
    def knows_issuer?(issuer)
      @verifier.respond_to?(:knows_issuer?) && @verifier.knows_issuer?(issuer) == true
    end

    # Verifies the SET with the verifier inside and asks the policies about it.
    def verify(encoded_set)
      token = @verifier.verify(encoded_set)
      EasySsf.check_policies(token, @policies)
      token
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} #{@verifier.inspect} policies=#{@policies.length}>"
    end
  end

  # The verifier with policies around it: a PolicyVerifier, or the verifier itself when there
  # are no policies.
  def self.with_policies(verifier, policies)
    policies.empty? ? verifier : PolicyVerifier.new(verifier, policies)
  end

  # The verifier a transmitter is to have, with the policies of the receiver: what its
  # configuration demands, the maximum age for instance, and the policies of the application.
  # The port of +SsfSetPolicies.apply+ of the Java library.
  #
  # A JwtVerifier takes the policies itself and is returned. It is given each policy it does not
  # have yet, by <tt>==</tt>: the verifier made of a configuration has the policy of that
  # configuration already, and is not given it a second time if the policy is equal to the one
  # it was made with, as two MaxAgePolicy with the same limits are.
  #
  # Any other verifier, one of the application that wraps the verifier of the receiver for
  # instance, is given the policies around it (with_policies). No verifier loses a policy by
  # this: one that is wrapped keeps what it demands, as it may be used on its own as well, so a
  # SET that passes through both is asked about twice, with the same answer.
  def self.apply_policies(verifier, policies)
    return with_policies(verifier, policies) unless verifier.is_a?(JwtVerifier)

    policies.each { |policy| verifier.add_policy(policy) unless verifier.policies.include?(policy) }
    verifier
  end
end
