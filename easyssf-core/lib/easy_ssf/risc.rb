# frozen_string_literal: true

module EasySsf
  # The RISC 1.0 events: the kinds of section 2 and typed access to their few attributes (the
  # +reason+ of an account-disabled, the +new-value+ of an identifier-changed, the
  # +credential_type+ of a credential-compromise). The port of +ssf/risc+ of the Go port and of
  # +org.easyssf.core.risc+.
  module Risc
    # The known kinds and their event type URIs as pairs, in the order of the specification.
    KNOWN = [
      [Kind::ACCOUNT_CREDENTIAL_CHANGE_REQUIRED, EventTypes::RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED],
      [Kind::ACCOUNT_PURGED, EventTypes::RISC_ACCOUNT_PURGED],
      [Kind::ACCOUNT_DISABLED, EventTypes::RISC_ACCOUNT_DISABLED],
      [Kind::ACCOUNT_ENABLED, EventTypes::RISC_ACCOUNT_ENABLED],
      [Kind::IDENTIFIER_CHANGED, EventTypes::RISC_IDENTIFIER_CHANGED],
      [Kind::IDENTIFIER_RECYCLED, EventTypes::RISC_IDENTIFIER_RECYCLED],
      [Kind::CREDENTIAL_COMPROMISE, EventTypes::RISC_CREDENTIAL_COMPROMISE],
      [Kind::OPT_IN, EventTypes::RISC_OPT_IN],
      [Kind::OPT_OUT_INITIATED, EventTypes::RISC_OPT_OUT_INITIATED],
      [Kind::OPT_OUT_CANCELLED, EventTypes::RISC_OPT_OUT_CANCELLED],
      [Kind::OPT_OUT_EFFECTIVE, EventTypes::RISC_OPT_OUT_EFFECTIVE],
      [Kind::RECOVERY_ACTIVATED, EventTypes::RISC_RECOVERY_ACTIVATED],
      [Kind::RECOVERY_INFORMATION_CHANGED, EventTypes::RISC_RECOVERY_INFORMATION_CHANGED],
      [Kind::SESSIONS_REVOKED, EventTypes::RISC_SESSIONS_REVOKED]
    ].each(&:freeze).freeze
  end
end
