# frozen_string_literal: true

module EasySsf
  # Who invoked an event, the +initiating_entity+ of CAEP 1.0, section 2.
  #
  # InitiatingEntity.from_value gives the entity of the value of an +initiating_entity+ member,
  # +nil+ if it is none of them: a transmitter may send what CAEP does not define.
  class InitiatingEntity < Enum
    # An administrative action.
    ADMIN = value("admin")
    # An action of the end user.
    USER = value("user")
    # A policy evaluation.
    POLICY = value("policy")
    # A system or platform assertion.
    SYSTEM = value("system")
  end
end
