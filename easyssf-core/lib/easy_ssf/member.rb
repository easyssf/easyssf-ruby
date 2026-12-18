# frozen_string_literal: true

module EasySsf
  # The members of a complex subject (SSF 1.0, section 5).
  module Member
    USER = "user"
    SESSION = "session"
    DEVICE = "device"
    APPLICATION = "application"
    TENANT = "tenant"
    ORG_UNIT = "org_unit"
    GROUP = "group"
  end

  # The members of a complex subject Subject gives access to, in the order of SSF 1.0.
  MEMBERS = [
    Member::USER, Member::SESSION, Member::DEVICE, Member::APPLICATION, Member::TENANT, Member::ORG_UNIT,
    Member::GROUP
  ].freeze
end
