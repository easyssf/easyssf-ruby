# frozen_string_literal: true

module EasySsf
  # The CAEP 1.0 events: the kinds of section 3 and typed access to their claims, the common ones
  # of section 2 (+event_timestamp+, +initiating_entity+, +reason_admin+, +reason_user+) and the
  # event-specific ones (+credential_type+, +change_type+, +current_level+, ...). The port of
  # +ssf/caep+ of the Go port and of +org.easyssf.core.caep+.
  module Caep
    # The known kinds and their event type URIs as pairs, in the order of the specification.
    KNOWN = [
      [Kind::SESSION_REVOKED, EventTypes::CAEP_SESSION_REVOKED],
      [Kind::TOKEN_CLAIMS_CHANGE, EventTypes::CAEP_TOKEN_CLAIMS_CHANGE],
      [Kind::CREDENTIAL_CHANGE, EventTypes::CAEP_CREDENTIAL_CHANGE],
      [Kind::ASSURANCE_LEVEL_CHANGE, EventTypes::CAEP_ASSURANCE_LEVEL_CHANGE],
      [Kind::DEVICE_COMPLIANCE_CHANGE, EventTypes::CAEP_DEVICE_COMPLIANCE_CHANGE],
      [Kind::SESSION_ESTABLISHED, EventTypes::CAEP_SESSION_ESTABLISHED],
      [Kind::SESSION_PRESENTED, EventTypes::CAEP_SESSION_PRESENTED],
      [Kind::RISK_LEVEL_CHANGE, EventTypes::CAEP_RISK_LEVEL_CHANGE]
    ].each(&:freeze).freeze

    # Reads a localizable claim as CAEP defines it (section 2): an object of texts by BCP 47
    # language tag. A plain string is kept under the key <tt>""</tt>, other values as their JSON;
    # +nil+ gives an empty Hash.
    def self.localized(value)
      case value
      when nil then {}
      when String then { "" => value }
      when Hash
        value.each_with_object({}) do |(tag, reason), reasons|
          next if reason.nil?

          reasons[tag] = reason.is_a?(String) ? reason : Internal.json_text(reason)
        end
      else { "" => Internal.json_text(value) }
      end
    end

    # Starts an empty payload, see PayloadBuilder.
    def self.new_payload
      PayloadBuilder.new
    end
  end
end
