# frozen_string_literal: true

require "monitor"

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

    ABSOLUTE_URI = /\A[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]*\z/
    # What a URI does not hold as it is (RFC 3986, section 2): a control character, a space, one
    # of the delimiters that are not allowed unencoded, and a <tt>%</tt> that begins no
    # percent-encoded octet.
    NO_URI_CHARACTER = /[\x00-\x20\x7f"<>\\^`{|}]|%(?![0-9A-Fa-f]{2})/
    private_constant :ABSOLUTE_URI, :NO_URI_CHARACTER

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
      # is not an absolute URI, the alias is already mapped to another URI, or it is the name of
      # an EventFamily in any case.
      def register_alias(name, uri)
        lock.synchronize do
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
        lock.synchronize { check(name, uri) }
        nil
      end

      # Checks whether EventFamily.register would accept the family, without registering it, for
      # validating a configuration before anything of it takes effect. Returns the family if it
      # exists with that namespace already, +nil+ otherwise. Raises ArgumentError if it would be
      # refused.
      def check_family(name, namespace)
        unless name.is_a?(String) && !Claims.blank?(name) && !name.match?(/[[:space:]]/)
          raise ArgumentError, "the name of an event family must not be empty or hold whitespace: #{name.inspect}"
        end
        if name.match?(%r{[:/]})
          raise ArgumentError,
                "the name of an event family must be a name without ':' or '/' and no URI: #{name.inspect}"
        end
        unless namespace.is_a?(String) && ABSOLUTE_URI.match?(namespace) && namespace.end_with?("/", ":")
          raise ArgumentError,
                "the namespace of an event family must be an absolute URI that ends with / or :, " \
                "not #{namespace.inspect}"
        end

        lock.synchronize { check_against_the_others(name, namespace) }
      end

      # Checks whether a family of that name and namespace, registered or not, would take the
      # event type with EventFamily#register_event_types, without registering anything, for
      # validating a configuration before anything of it takes effect. Returns the alias and the
      # URI it would register, as a pair. Raises ArgumentError if it would be refused.
      def check_family_event_type(name, namespace, event_name)
        built_in = EventFamily.named(name)&.built_in? == true
        alias_name = Internal.family_alias(name, namespace, built_in, event_name)
        uri = namespace + Internal.event_name(name, namespace, event_name)
        check_alias(alias_name, uri)
        [alias_name, uri]
      end

      # The known aliases and their event type URIs, built-in and registered, as pairs sorted by alias.
      def aliases
        lock.synchronize { @uri_by_alias.sort }
      end

      # Whether the name is a known alias.
      def alias?(name)
        lock.synchronize { @uri_by_alias.key?(name) }
      end

      # Resolves an alias to its event type URI. Anything that is not a known alias is returned
      # unchanged, so full URIs (including vendor specific ones) pass through. A Symbol is read as
      # its name.
      def resolve(alias_or_uri)
        alias_or_uri = alias_or_uri.name if alias_or_uri.is_a?(Symbol)
        lock.synchronize { @uri_by_alias.fetch(alias_or_uri, alias_or_uri) }
      end

      # Resolves what names event types where several are listed, the event types a stream asks
      # for or a transmitter supports: an alias or a URI is the event type it is, as with
      # resolve, and the name of an EventFamily, in any case, is all event types of that family
      # that are known by name, see of_family. So +caep+ is every CAEP event type easyssf has a
      # constant for, and the name of a family an application registered is the event types it
      # registered for it. For what an application says: what a peer sent is event types and is
      # not read that way.
      #
      # Returns the event type URIs, each once, in the order they were named.
      #
      # Raises ArgumentError if a name is no event type, neither a URI nor an alias (in any case)
      # nor a family, or a family is named that has no event types known by name, which would be
      # a list of nothing.
      def resolve_all(names)
        names.each_with_object([]) do |name, resolved|
          family = EventFamily.named(name)
          next resolved.concat(listed_of(family)) unless family.nil?

          # a misspelled alias would be asked of a transmitter, or published in the metadata of
          # one, as an event type that is no URI (RFC 8417, section 2.2)
          event_type = resolve_name(name)
          unless absolute_uri?(event_type)
            raise ArgumentError,
                  "#{name.inspect} is no event type: neither the URI of one, nor an alias, nor a family"
          end
          resolved << event_type
        end.uniq
      end

      # The alias of the given event type URI, or the URI itself if it has none.
      def alias_of(event_type_uri)
        lock.synchronize { @alias_by_uri.fetch(event_type_uri, event_type_uri) }
      end

      # The event type a configuration names: its URI, its alias, or its alias in another case
      # than it is written in, if only one alias is written that way. A configuration does not
      # always keep the case of a name: the environment variable <tt>..._CAEPSESSIONREVOKED</tt>
      # is the key +caepsessionrevoked+. Unlike resolve this tells when a name is no event type,
      # so that a setting for nothing is noticed: +nil+ for a name that is neither an absolute
      # URI (RFC 8417, section 2.2 has event types as URIs) nor an alias. A Symbol is read as its
      # name.
      def resolve_name(name)
        name = name.name if name.is_a?(Symbol)
        return nil unless name.is_a?(String)

        lock.synchronize do
          resolved = @uri_by_alias.fetch(name, name)
          next resolved if ABSOLUTE_URI.match?(resolved)

          folded = Internal.fold(name)
          found = @uri_by_alias.filter_map { |known, uri| uri if Internal.fold(known) == folded }.uniq
          found.one? ? found.first : nil
        end
      end

      # The EventFamily of the event type, +nil+ if its URI is in the namespace of none.
      def family_of(alias_or_uri)
        EventFamily.of(resolve(alias_or_uri))
      end

      # The event types of a family: of a specification the ones easyssf has a constant for, as
      # URIs in the order of the specification; of a registered family the ones an alias was
      # registered for, sorted.
      def of_family(family)
        return BUILT_IN.filter_map { |_, uri| uri if EventFamily.of(uri).equal?(family) } if family.built_in?

        lock.synchronize { @uri_by_alias.values.uniq }.select { |uri| EventFamily.of(uri).equal?(family) }.sort
      end

      # The event types a stream can deliver: those of CAEP, RISC and SCIM Events that easyssf
      # has a constant for, family by family in the order of their specifications. The events
      # about a stream itself (EventFamily::SSF) are not among them, as nobody asks for them, and
      # neither is what register_alias added: an application that offers event types of its own
      # names them.
      def deliverable
        BUILT_IN.filter_map { |_, uri| uri unless uri.start_with?(SSF_NAMESPACE) }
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

      # Whether the text is an absolute URI (RFC 3986): a scheme, a colon, and nothing a URI does
      # not hold as it is. Not API.
      def absolute_uri?(uri) # :nodoc:
        uri.is_a?(String) && ABSOLUTE_URI.match?(uri) && !NO_URI_CHARACTER.match?(uri)
      end

      private

      # families and aliases are registered under one lock, so that a name cannot become both
      def lock
        Internal::EVENT_NAMES_LOCK
      end

      def in_namespace?(alias_or_uri, namespace)
        resolved = resolve(alias_or_uri)
        resolved.is_a?(String) && resolved.start_with?(namespace)
      end

      def listed_of(family)
        of_the_family = of_family(family)
        return of_the_family unless of_the_family.empty?

        raise ArgumentError,
              "the event family #{family.name} has no event types that are known by name: register them " \
              "with the family"
      end

      def check(name, uri)
        unless name.is_a?(String) && !Claims.blank?(name) && !name.match?(%r{[:/]}) && name == name.strip
          raise ArgumentError,
                "an event type alias must be a name without ':' or '/' and surrounding whitespace: #{name.inspect}"
        end
        # RFC 8417, section 2.2: an event type is a URI. A text with a colon and a blank is none,
        # and the alias would stand for it where event types are listed
        raise ArgumentError, "an event type must be an absolute URI: #{uri.inspect}" unless absolute_uri?(uri)
        unless EventFamily.named(name).nil?
          raise ArgumentError,
                "the name #{name.inspect} is the one of an event family and cannot be an alias of an event " \
                "type as well"
        end

        existing = @uri_by_alias[name]
        return if existing.nil? || existing == uri

        raise ArgumentError, "the event type alias #{name.inspect} is already mapped to #{existing}, not to #{uri}"
      end

      def check_against_the_others(name, namespace)
        named = EventFamily.named(name)
        unless named.nil?
          return named if named.namespace == namespace

          raise ArgumentError,
                "the event family #{named.name} has the namespace #{named.namespace} and cannot have " \
                "#{namespace} as well"
        end
        folded = Internal.fold(name)
        if @uri_by_alias.each_key.any? { |known| Internal.fold(known) == folded }
          raise ArgumentError,
                "the name #{name.inspect} is an alias of an event type and cannot be the name of an event " \
                "family as well"
        end
        other = EventFamily.values.find { |family| family.namespace == namespace }
        return nil if other.nil?

        raise ArgumentError,
              "the namespace #{namespace} is the one of the event family #{other.name} and cannot be the " \
              "one of #{name}"
      end
    end
  end

  # Helpers of the library, not API.
  module Internal
    # Families and aliases are registered under one lock, so that a name cannot become both at
    # once. A Monitor: registering a family checks its name against the aliases.
    EVENT_NAMES_LOCK = Monitor.new

    # A name as it is compared whatever its case is, of a family and of an alias alike: the two
    # must not differ for any letter, or a name could be registered as both.
    def self.fold(name)
      name.downcase(:fold)
    end

    # The name of an event type as it follows the namespace, from what a configuration may write
    # for it.
    def self.event_name(family, namespace, event_name)
      name = event_name.to_s.strip
      raise ArgumentError, "the name of an event type must not be empty" if name.empty?

      if name.start_with?(namespace)
        name = name.delete_prefix(namespace)
      else
        # a URL or a URN of another namespace; a name may hold a colon itself, as
        # prov:create:full of SCIM does
        if name.include?("://") || name[0, 4].casecmp?("urn:")
          raise ArgumentError,
                "the event type #{name} is not one of the family #{family}, whose event types begin with " \
                "#{namespace}"
        end
        # "/credential-issued" below a namespace that ends with "/"
        name = name.delete_prefix(namespace[-1])
      end
      if name.empty? || name.match?(/[[:space:]]/)
        raise ArgumentError,
              "the name of an event type must not be empty and not hold whitespace: #{event_name.inspect}"
      end
      unless EventTypes.absolute_uri?(namespace + name)
        raise ArgumentError, "the event type of the family #{family} must be an absolute URI: #{namespace + name}"
      end

      name
    end

    # The alias of an event type of a family, by the name of the event type.
    def self.family_alias(family, namespace, built_in, event_name)
      name = event_name(family, namespace, event_name)
      if built_in
        # some aliases spell out more than the URI, as ScimMiscAsyncResponse does
        uri = namespace + name
        known = EventTypes.alias_of(uri)
        return known unless known == uri
      end
      pascal_case(family) + pascal_case(name)
    end

    # Each word with a capital, without what is between the words.
    def self.pascal_case(name)
      name.split(/[^A-Za-z0-9]+/).reject(&:empty?).map do |word|
        # a word in capitals is a word: CAEP is Caep
        rest = word[1..]
        word[0].upcase + (word == word.upcase ? rest.downcase : rest)
      end.join
    end
  end
end
