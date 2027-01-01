# frozen_string_literal: true

module WiseTransmitter
  # The event types of the OpenID WISE profile (draft), each with what it is about and the
  # members its payload has to have. easyssf has no such list, as the profile is a draft: its
  # names and its namespace may still change. This one is the application's, and it is what
  # changes when the draft does.
  #
  # Every event has an +event_timestamp+ as well (WISE, "Common Mandatory Claims"), which the
  # application adds when it publishes.
  module Wise
    # The name of the family, which stands for all its event types where event types are listed.
    FAMILY = "wise"
    # What the URIs of the event types begin with.
    NAMESPACE = "https://schemas.openid.net/secevent/wise/event-type/"
    # What an event is about: a workload, by its Workload Identifier (WISE, "URI Format").
    WORKLOAD = "workload"
    # What an event is about: the trust domain as a whole, by its origin (WISE, "Trust Domain
    # Subject").
    TRUST_DOMAIN = "trust_domain"

    # The names of the event types by what they are about, each with the members its payload has
    # to have; in the order of the draft within each.
    ABOUT = {
      WORKLOAD => {
        # Workload credential lifecycle
        "credential-issued" => %w[credential_type],
        "credential-rotated" => %w[credential_type],
        "credential-revoked" => %w[credential_type],
        "credential-compromised" => %w[credential_type],
        "credential-renewal-failure" => %w[credential_type],
        # Workload lifecycle
        "workload-disabled" => [],
        "workload-enabled" => [],
        "workload-degraded" => %w[trust_level],
        "workload-restored" => [],
        "workload-purged" => [],
        # Posture evaluation
        "posture-evaluation-failed" => [],
        "posture-evaluation-succeeded" => [],
        # Runtime posture
        "workload-baseline-changed" => [],
        "workload-compromised" => [],
        "anomalous-behavior-detected" => [],
        # Supply chain
        "workload-provenance-changed" => %w[change_type],
        "workload-vulnerability-status-changed" => %w[vulnerability_id status]
      },
      TRUST_DOMAIN => {
        # Trust and federation, about the trust domain as a whole
        "trust-anchor-added" => %w[anchor_type trust_domain],
        "trust-anchor-rotated" => %w[anchor_type trust_domain],
        "trust-anchor-revoked" => %w[anchor_type trust_domain],
        "trust-domain-federation-established" => %w[trust_domain],
        "trust-domain-federation-updated" => %w[trust_domain],
        "trust-domain-federation-revoked" => %w[trust_domain],
        # The policies are about the trust domain
        "issuance-policy-changed" => [],
        "posture-evaluation-policy-changed" => [],
        "validation-policy-changed" => []
      }
    }.freeze
    private_constant :ABOUT

    class << self
      # All event types of the draft, each an EventType.
      def event_types
        @event_types ||= ABOUT.flat_map do |scope, names|
          names.map { |name, required| EventType.new(name: name, scope: scope, required: required) }
        end.freeze
      end

      # The event type of that name in the profile, +nil+ if the profile has none.
      def named(name)
        event_types.find { |event_type| event_type.name == name }
      end

      # Registers the family and its event types with easyssf, so that each has an alias and the
      # name of the family stands for all of them (<tt>events_supported: ["wise"]</tt>).
      # Registering them again changes nothing. Returns the EasySsf::EventFamily.
      def register
        EasySsf::EventFamily.register(FAMILY, NAMESPACE).register_event_types(*event_types.map(&:name))
      end
    end
  end
end
