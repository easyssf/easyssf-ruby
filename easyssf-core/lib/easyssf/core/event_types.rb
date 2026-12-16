# frozen_string_literal: true

module EasySsf
  # The event type URIs defined by OpenID SSF, CAEP and RISC, and by SCIM Events (RFC 9967),
  # together with short aliases (for example +CaepSessionRevoked+) that can be used wherever an
  # event type is expected.
  #
  # Event types are identified by their URIs; the aliases are a convenience of easyssf, the family
  # and the event name in PascalCase. Both forms are accepted wherever an event type is named;
  # EventTypes.resolve goes from one to the other. Vendor specific event types get aliases of their
  # own with EventTypes.register_alias.
  #
  # The constants are the event types of SSF 1.0 (section 8.1.4), CAEP 1.0 (section 3), RISC 1.0
  # (section 2) and SCIM Events (RFC 9967), by URI.
  module EventTypes
    SSF_NAMESPACE = "https://schemas.openid.net/secevent/ssf/event-type/"
    CAEP_NAMESPACE = "https://schemas.openid.net/secevent/caep/event-type/"
    RISC_NAMESPACE = "https://schemas.openid.net/secevent/risc/event-type/"
    SCIM_NAMESPACE = "urn:ietf:params:scim:event:"

    # SSF 1.0, section 8.1.4.1, the stream verification event.
    SSF_STREAM_VERIFICATION = "#{SSF_NAMESPACE}verification".freeze
    # SSF 1.0, section 8.1.4.2, the stream was updated.
    SSF_STREAM_UPDATED = "#{SSF_NAMESPACE}stream-updated".freeze

    # CAEP 1.0, 3.1
    CAEP_SESSION_REVOKED = "#{CAEP_NAMESPACE}session-revoked".freeze
    # CAEP 1.0, 3.2
    CAEP_TOKEN_CLAIMS_CHANGE = "#{CAEP_NAMESPACE}token-claims-change".freeze
    # CAEP 1.0, 3.3
    CAEP_CREDENTIAL_CHANGE = "#{CAEP_NAMESPACE}credential-change".freeze
    # CAEP 1.0, 3.4
    CAEP_ASSURANCE_LEVEL_CHANGE = "#{CAEP_NAMESPACE}assurance-level-change".freeze
    # CAEP 1.0, 3.5
    CAEP_DEVICE_COMPLIANCE_CHANGE = "#{CAEP_NAMESPACE}device-compliance-change".freeze
    # CAEP 1.0, 3.6
    CAEP_SESSION_ESTABLISHED = "#{CAEP_NAMESPACE}session-established".freeze
    # CAEP 1.0, 3.7
    CAEP_SESSION_PRESENTED = "#{CAEP_NAMESPACE}session-presented".freeze
    # CAEP 1.0, 3.8
    CAEP_RISK_LEVEL_CHANGE = "#{CAEP_NAMESPACE}risk-level-change".freeze

    # RISC 1.0, 2.1
    RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED = "#{RISC_NAMESPACE}account-credential-change-required".freeze
    # RISC 1.0, 2.2
    RISC_ACCOUNT_PURGED = "#{RISC_NAMESPACE}account-purged".freeze
    # RISC 1.0, 2.3
    RISC_ACCOUNT_DISABLED = "#{RISC_NAMESPACE}account-disabled".freeze
    # RISC 1.0, 2.4
    RISC_ACCOUNT_ENABLED = "#{RISC_NAMESPACE}account-enabled".freeze
    # RISC 1.0, 2.5
    RISC_IDENTIFIER_CHANGED = "#{RISC_NAMESPACE}identifier-changed".freeze
    # RISC 1.0, 2.6
    RISC_IDENTIFIER_RECYCLED = "#{RISC_NAMESPACE}identifier-recycled".freeze
    # RISC 1.0, 2.7
    RISC_CREDENTIAL_COMPROMISE = "#{RISC_NAMESPACE}credential-compromise".freeze
    # RISC 1.0, 2.8.1
    RISC_OPT_IN = "#{RISC_NAMESPACE}opt-in".freeze
    # RISC 1.0, 2.8.2
    RISC_OPT_OUT_INITIATED = "#{RISC_NAMESPACE}opt-out-initiated".freeze
    # RISC 1.0, 2.8.3
    RISC_OPT_OUT_CANCELLED = "#{RISC_NAMESPACE}opt-out-cancelled".freeze
    # RISC 1.0, 2.8.4
    RISC_OPT_OUT_EFFECTIVE = "#{RISC_NAMESPACE}opt-out-effective".freeze
    # RISC 1.0, 2.9
    RISC_RECOVERY_ACTIVATED = "#{RISC_NAMESPACE}recovery-activated".freeze
    # RISC 1.0, 2.10
    RISC_RECOVERY_INFORMATION_CHANGED = "#{RISC_NAMESPACE}recovery-information-changed".freeze
    # All sessions of the account were revoked (RISC 1.0, section 2.11). Deprecated by RISC in
    # favour of CAEP_SESSION_REVOKED, but still emitted by some transmitters.
    RISC_SESSIONS_REVOKED = "#{RISC_NAMESPACE}sessions-revoked".freeze

    # RFC 9967, 2.3.1
    SCIM_FEED_ADD = "#{SCIM_NAMESPACE}feed:add".freeze
    # RFC 9967, 2.3.2
    SCIM_FEED_REMOVE = "#{SCIM_NAMESPACE}feed:remove".freeze
    # RFC 9967, 2.4.1
    SCIM_PROV_CREATE_NOTICE = "#{SCIM_NAMESPACE}prov:create:notice".freeze
    # RFC 9967, 2.4.1
    SCIM_PROV_CREATE_FULL = "#{SCIM_NAMESPACE}prov:create:full".freeze
    # RFC 9967, 2.4.2
    SCIM_PROV_PATCH_NOTICE = "#{SCIM_NAMESPACE}prov:patch:notice".freeze
    # RFC 9967, 2.4.2
    SCIM_PROV_PATCH_FULL = "#{SCIM_NAMESPACE}prov:patch:full".freeze
    # RFC 9967, 2.4.3
    SCIM_PROV_PUT_NOTICE = "#{SCIM_NAMESPACE}prov:put:notice".freeze
    # RFC 9967, 2.4.3
    SCIM_PROV_PUT_FULL = "#{SCIM_NAMESPACE}prov:put:full".freeze
    # RFC 9967, 2.4.4
    SCIM_PROV_DELETE = "#{SCIM_NAMESPACE}prov:delete".freeze
    # RFC 9967, 2.4.5
    SCIM_PROV_ACTIVATE = "#{SCIM_NAMESPACE}prov:activate".freeze
    # RFC 9967, 2.4.6
    SCIM_PROV_DEACTIVATE = "#{SCIM_NAMESPACE}prov:deactivate".freeze
    # RFC 9967, 2.5.1.3
    SCIM_MISC_ASYNC_RESPONSE = "#{SCIM_NAMESPACE}misc:asyncresp".freeze

    BUILT_IN = [
      ["SsfStreamVerification", SSF_STREAM_VERIFICATION],
      ["SsfStreamUpdated", SSF_STREAM_UPDATED],
      ["CaepSessionRevoked", CAEP_SESSION_REVOKED],
      ["CaepTokenClaimsChange", CAEP_TOKEN_CLAIMS_CHANGE],
      ["CaepCredentialChange", CAEP_CREDENTIAL_CHANGE],
      ["CaepAssuranceLevelChange", CAEP_ASSURANCE_LEVEL_CHANGE],
      ["CaepDeviceComplianceChange", CAEP_DEVICE_COMPLIANCE_CHANGE],
      ["CaepSessionEstablished", CAEP_SESSION_ESTABLISHED],
      ["CaepSessionPresented", CAEP_SESSION_PRESENTED],
      ["CaepRiskLevelChange", CAEP_RISK_LEVEL_CHANGE],
      ["RiscAccountCredentialChangeRequired", RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED],
      ["RiscAccountPurged", RISC_ACCOUNT_PURGED],
      ["RiscAccountDisabled", RISC_ACCOUNT_DISABLED],
      ["RiscAccountEnabled", RISC_ACCOUNT_ENABLED],
      ["RiscIdentifierChanged", RISC_IDENTIFIER_CHANGED],
      ["RiscIdentifierRecycled", RISC_IDENTIFIER_RECYCLED],
      ["RiscCredentialCompromise", RISC_CREDENTIAL_COMPROMISE],
      ["RiscOptIn", RISC_OPT_IN],
      ["RiscOptOutInitiated", RISC_OPT_OUT_INITIATED],
      ["RiscOptOutCancelled", RISC_OPT_OUT_CANCELLED],
      ["RiscOptOutEffective", RISC_OPT_OUT_EFFECTIVE],
      ["RiscRecoveryActivated", RISC_RECOVERY_ACTIVATED],
      ["RiscRecoveryInformationChanged", RISC_RECOVERY_INFORMATION_CHANGED],
      ["RiscSessionsRevoked", RISC_SESSIONS_REVOKED],
      ["ScimFeedAdd", SCIM_FEED_ADD],
      ["ScimFeedRemove", SCIM_FEED_REMOVE],
      ["ScimProvCreateNotice", SCIM_PROV_CREATE_NOTICE],
      ["ScimProvCreateFull", SCIM_PROV_CREATE_FULL],
      ["ScimProvPatchNotice", SCIM_PROV_PATCH_NOTICE],
      ["ScimProvPatchFull", SCIM_PROV_PATCH_FULL],
      ["ScimProvPutNotice", SCIM_PROV_PUT_NOTICE],
      ["ScimProvPutFull", SCIM_PROV_PUT_FULL],
      ["ScimProvDelete", SCIM_PROV_DELETE],
      ["ScimProvActivate", SCIM_PROV_ACTIVATE],
      ["ScimProvDeactivate", SCIM_PROV_DEACTIVATE],
      ["ScimMiscAsyncResponse", SCIM_MISC_ASYNC_RESPONSE]
    ].freeze
    private_constant :BUILT_IN

    @lock = Mutex.new
    @uri_by_alias = BUILT_IN.to_h
    @alias_by_uri = BUILT_IN.to_h { |name, uri| [uri, name] }

    class << self
      # Registers an alias for an event type URI, for example of a vendor specific event type, so
      # that it can be used wherever an event type is named: in handlers, in the events requested
      # of a stream, in configuration. Aliases are a convenience of easyssf, the URIs stay the
      # canonical names.
      #
      # Aliases do not conflict: an alias cannot be redefined to another URI, neither a built-in
      # one nor one registered before. A URI may have several aliases; the first one registered is
      # the one alias_of returns. Registering a mapping that exists already does nothing.
      #
      # Raises ArgumentError if the alias is not a name without <tt>:</tt> or <tt>/</tt>, the URI
      # is not an absolute URI, or the alias is already mapped to another URI.
      def register_alias(name, uri)
        @lock.synchronize do
          check(name, uri)
          name = -name
          uri = -uri
          @uri_by_alias[name] = uri
          @alias_by_uri[uri] ||= name
        end
        nil
      end

      # Checks whether register_alias would accept the alias, without registering it, for
      # validating a configuration before anything of it takes effect. Raises ArgumentError if not.
      def check_alias(name, uri)
        @lock.synchronize { check(name, uri) }
        nil
      end

      # The known aliases and their event type URIs, built-in and registered, as pairs sorted by alias.
      def aliases
        @lock.synchronize { @uri_by_alias.sort }
      end

      # Whether the name is a known alias.
      def alias?(name)
        @lock.synchronize { @uri_by_alias.key?(name) }
      end

      # Resolves an alias to its event type URI. Anything that is not a known alias is returned
      # unchanged, so full URIs (including vendor specific ones) pass through. A Symbol is read as
      # its name.
      def resolve(alias_or_uri)
        alias_or_uri = alias_or_uri.name if alias_or_uri.is_a?(Symbol)
        @lock.synchronize { @uri_by_alias.fetch(alias_or_uri, alias_or_uri) }
      end

      # The alias of the given event type URI, or the URI itself if it has none.
      def alias_of(event_type_uri)
        @lock.synchronize { @alias_by_uri.fetch(event_type_uri, event_type_uri) }
      end

      # Whether the event type is in the CAEP namespace, one of the events of CAEP 1.0 or a later one.
      def caep_event?(alias_or_uri)
        in_namespace?(alias_or_uri, CAEP_NAMESPACE)
      end

      # Whether the event type is in the RISC namespace, one of the events of RISC 1.0 or a later one.
      def risc_event?(alias_or_uri)
        in_namespace?(alias_or_uri, RISC_NAMESPACE)
      end

      # Whether the event type is in the SSF namespace, a stream management event.
      def ssf_event?(alias_or_uri)
        in_namespace?(alias_or_uri, SSF_NAMESPACE)
      end

      # Whether the event type is one of SCIM Events (RFC 9967).
      def scim_event?(alias_or_uri)
        in_namespace?(alias_or_uri, SCIM_NAMESPACE)
      end

      private

      def in_namespace?(alias_or_uri, namespace)
        resolved = resolve(alias_or_uri)
        resolved.is_a?(String) && resolved.start_with?(namespace)
      end

      def check(name, uri)
        unless name.is_a?(String) && !Claims.blank?(name) && !name.match?(%r{[:/]}) && name == name.strip
          raise ArgumentError,
                "an event type alias must be a name without ':' or '/' and surrounding whitespace: #{name.inspect}"
        end
        unless uri.is_a?(String) && !Claims.blank?(uri) && uri.include?(":") && uri == uri.strip
          raise ArgumentError, "an event type must be an absolute URI: #{uri.inspect}"
        end

        existing = @uri_by_alias[name]
        return if existing.nil? || existing == uri

        raise ArgumentError, "the event type alias #{name.inspect} is already mapped to #{existing}, not to #{uri}"
      end
    end
  end
end
