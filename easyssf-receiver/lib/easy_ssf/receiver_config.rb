# frozen_string_literal: true

# The configuration of the receiver: the keys of the Spring Boot starter and the .NET options in
# kebab-case under <tt>easyssf.receiver</tt>, as in the Go, Rust and Python ports. A tree of plain
# objects with the defaults of the Java starter; EasySsf::ReceiverConfig.from_hash binds it from
# any Hash (a parsed YAML or JSON file) and EasySsf::ReceiverConfig#validate reports every failure
# at once without changing anything. Durations are Numeric seconds bound from <tt>"30s"</tt>,
# <tt>"24h"</tt>, <tt>"1h30m"</tt> or a bare number of seconds; data sizes are Integer bytes bound
# from <tt>"4MB"</tt>, <tt>"512KB"</tt> or a bare number of bytes.
module EasySsf
  # The key the settings are bound from.
  CONFIGURATION_SECTION = "easyssf.receiver"

  # The configuration of the receiver, bound from <tt>easyssf.receiver</tt>. The settings of the
  # default transmitter sit directly under it (the inherited settings), further transmitters
  # under +transmitters+.
  #
  #   config = EasySsf::ReceiverConfig.from_hash(YAML.safe_load_file("ssf.yml").dig("easyssf", "receiver"))
  #   config.validate
  class ReceiverConfig < TransmitterConfig
    # Whether the SSF receiver is enabled.
    setting :enabled, :boolean, true
    # Families of event types of the application, or of a profile that is still a draft, by their
    # name: +namespace+ is what the URIs of their event types begin with, +event-types+ are its
    # event types, each by what follows the namespace (+workload-disabled+), which get an alias,
    # the name of the family and their own in Pascal case (+WiseWorkloadDisabled+). The namespace
    # alone may be the value of the family:
    # <tt>wise = https://schemas.openid.net/secevent/wise/event-type/</tt>. A family is named
    # where a setting names one, <tt>set-validation.event-max-age.wise</tt>, and for all its
    # event types in <tt>stream.events-requested</tt>. A name or a namespace that another family
    # has is refused, and a name is a family or an alias of an event type, never both. Each value
    # is the namespace (a String) or an EventFamilySettings.
    setting :event_families, :families
    # What an event does, by event type (alias or URI; an alias is found whatever its case is):
    # to the local sessions of an application that gave the receiver a SessionTerminator,
    # +terminate-session+ (the session it names, or all sessions of the user if it names none),
    # +logout-user+ (the session it names, if any, and all sessions of the user) or
    # +require-authentication+ (the login is taken out of the session, which stays); in any
    # application +log+, +ignore+, or the name of an EventAction given to the receiver. Entries
    # add to the defaults, DEFAULT_EVENT_ACTIONS. A key that is no event type fails the start.
    setting :event_actions, :string_map
    # Aliases for event type URIs, e.g. <tt>AcmeLogin = https://events.acme.example/login</tt>,
    # usable wherever an event type is named. They add to the built-in aliases and cannot redefine
    # one.
    setting :event_aliases, :string_map
    # The members of a complex subject the application interprets. A SET with a member a
    # transmitter declared critical (+critical_subject_members+) that is not listed here is
    # rejected. Empty, the default, means the members +Subject+ gives access to.
    setting :understood_subject_members, :strings
    # Further transmitters by name (a String), each a TransmitterConfig. The settings at
    # <tt>easyssf.receiver</tt> configure the transmitter named +default+.
    setting :transmitters, { String => TransmitterConfig }
    # Outbound HTTP calls to the transmitter, an HttpConfig.
    setting :http, HttpConfig
    # The de-duplication of SETs by +jti+, a DedupConfig.
    setting :dedup, DedupConfig
    # The revocation of access tokens and sessions by security events, a RevocationConfig.
    setting :revocation, RevocationConfig
    # The termination of server-side sessions by security events, a SessionTerminationConfig.
    setting :session_termination, SessionTerminationConfig
    # The database stores, when the application uses them, a DataConfig.
    setting :data, DataConfig

    # What from_hash could not bind, a value of the wrong type or a key it does not know,
    # reported by validate; empty for a configuration built in code. Not a setting: it takes no
    # part in +==+, +inspect+ and +to_h+.
    attr_accessor :binding_failures

    # Binds the configuration from the Hash under <tt>easyssf.receiver</tt> of a parsed YAML or
    # JSON file: kebab-case keys (snake_case is accepted too, Strings as well as Symbols), nested
    # Hashes for the sections, durations as <tt>"30s"</tt>, <tt>"24h"</tt> or seconds. No failure
    # is raised here: a value of the wrong type keeps the default, and it is reported by validate
    # with its key. An empty String for a setting without a default is +nil+.
    #
    # +strict+ says whether a key the configuration does not know is a failure too, as a typo in
    # <tt>push.expected-auth-header</tt> would otherwise leave the push endpoint without the
    # header it expects; validate reports it with the key it resembles. +false+ ignores unknown
    # keys, as the Spring Boot, .NET and Go bindings do, for a Hash that carries settings of other
    # software.
    #
    # Raises ArgumentError if +hash+ is not a Hash.
    def self.from_hash(hash, strict: true)
      raise ArgumentError, "the configuration must be a Hash, not #{hash.class}" unless hash.is_a?(Hash)

      failures = []
      config = bind(hash, CONFIGURATION_SECTION, failures, strict)
      config.binding_failures = failures
      config
    end

    # Takes the settings as keyword arguments, see ConfigSection.
    def initialize(**values)
      super
      @binding_failures = []
    end

    # What the application settles once for all of easyssf in it, the families and aliases of
    # event types, as Settings: registered for the process when the receiver is built, so they
    # are there for a transmitter in the same application as well.
    def settings
      Settings.new(event_families: event_families, event_aliases: event_aliases)
    end

    # The aliases the configuration makes, which are not registered yet when it is validated:
    # +event-aliases+, and the ones the event types of +event-families+ get. An event type that
    # would be refused is left out; validate reports it.
    def configured_aliases
      aliases = event_aliases.to_h { |name, uri| [name.to_s, uri] }
      settings.event_families.each do |name, family|
        family.event_types.each do |event_type|
          alias_name, uri = EventTypes.check_family_event_type(name, family.namespace, event_type)
          aliases[alias_name] ||= uri
        rescue ArgumentError
          next
        end
      end
      aliases
    end

    # What each event type does: the name of the action by event type URI, the
    # DEFAULT_EVENT_ACTIONS with what +event-actions+ says for itself, and with the deprecated
    # lists of +session-termination+, each of which replaces the events mapped to its action when
    # it is set. No entry for +ignore+. Reads the aliases as they are registered, so the receiver
    # calls it once the +event-aliases+ are.
    #
    # Raises UnknownEventTypeError if a key of +event-actions+ is no event type.
    def resolved_event_actions
      resolved = EasySsf.resolve_action_names(DEFAULT_EVENT_ACTIONS.merge(event_actions))
      user_event_types = Array(session_termination.user_event_types)
      unless user_event_types.empty?
        resolved.reject! { |_, action| action == EventAction::LOGOUT_USER }
        user_event_types.each { |event_type| resolved[EventTypes.resolve(event_type)] = EventAction::LOGOUT_USER }
      end
      session_event_types = Array(session_termination.session_event_types)
      unless session_event_types.empty?
        resolved.reject! { |_, action| action == EventAction::TERMINATE_SESSION }
        # an event type of both lists did both until 0.9.0, which ended all sessions of the
        # user: the list of sessions does not take that away from an event that logs the user
        # out, by a list or by its default
        session_event_types.each do |event_type|
          uri = EventTypes.resolve(event_type)
          resolved[uri] = EventAction::TERMINATE_SESSION unless resolved[uri] == EventAction::LOGOUT_USER
        end
      end
      resolved.reject { |_, action| action == EventAction::IGNORE }
    end

    # The transmitters by name: +default+ for the settings at <tt>easyssf.receiver</tt>, if it
    # names an issuer, and the ones under +transmitters+; +default+ first.
    def all_transmitters
      all = {}
      all[DEFAULT_TRANSMITTER_NAME] = default_transmitter unless Claims.blank?(transmitter_issuer)
      all.merge!(transmitters)
    end

    # The settings at <tt>easyssf.receiver</tt> as a TransmitterConfig, the transmitter named
    # +default+; a shallow copy, the sections are shared.
    def default_transmitter
      TransmitterConfig.new(**TransmitterConfig.settings.to_h { |setting| [setting.name, public_send(setting.name)] })
    end

    # The names of the configured transmitters, sorted, +default+ first.
    def transmitter_names
      all = all_transmitters
      names = all.keys.reject { |name| name == DEFAULT_TRANSMITTER_NAME }.sort_by(&:to_s)
      names.unshift(DEFAULT_TRANSMITTER_NAME) if all.key?(DEFAULT_TRANSMITTER_NAME)
      names
    end

    # Checks the configuration the way the receiver does when it builds its parts and raises
    # everything that is wrong at once. Pure: registers no alias, changes nothing. Returns an
    # empty Array if the configuration is usable.
    #
    # The arguments are unused, the signature of TransmitterConfig#validate: the default
    # transmitter is checked under its own name, and the aliases and families are the ones of
    # this configuration.
    #
    # Raises ConfigurationError with every failure, each prefixed with the key of the setting.
    def validate(_name = DEFAULT_TRANSMITTER_NAME, _event_aliases = nil, _event_families = nil)
      failures = binding_failures.dup
      if enabled
        validate_transmitters(failures)
        validate_sections(failures)
      end
      raise ConfigurationError, failures unless failures.empty?

      []
    end

    private

    def validate_transmitters(failures)
      section = CONFIGURATION_SECTION
      all = all_transmitters
      if all.empty?
        failures <<
          "#{section}.transmitter-issuer: The issuer of the SSF transmitter must be configured, " \
          "or transmitters under #{section}.transmitters. Set #{section}.enabled = " \
          "false to switch the receiver off"
      end
      if transmitters.key?(DEFAULT_TRANSMITTER_NAME) && !Claims.blank?(transmitter_issuer)
        failures <<
          "#{section}.transmitters.#{DEFAULT_TRANSMITTER_NAME}: The transmitter named " \
          "'#{DEFAULT_TRANSMITTER_NAME}' is the one configured at #{section}, it cannot be " \
          "configured under #{section}.transmitters as well"
      end
      by_issuer = {}
      configured = configured_aliases
      transmitter_names.each do |name|
        transmitter = all[name]
        if Claims.blank?(name.to_s)
          failures << "#{section}.transmitters: A transmitter under #{section}.transmitters needs a name"
        end
        failures.concat(transmitter.validate(name, configured, event_families))
        next if Claims.blank?(transmitter.transmitter_issuer)

        issuer = transmitter.transmitter_issuer.strip
        if by_issuer.key?(issuer)
          failures <<
            "#{section}.transmitters: The transmitters '#{name}' and '#{by_issuer[issuer]}' have the same issuer " \
            "#{issuer}"
        end
        by_issuer[issuer] = name
      end
    end

    def validate_sections(failures)
      section = CONFIGURATION_SECTION
      path = push.endpoint_path
      if Claims.blank?(path) || !path.start_with?("/")
        failures <<
          "#{section}.push.endpoint-path: The path of the push endpoint must start with '/' (value: '#{path}')"
      end
      if push.push_endpoints.nil?
        failures <<
          "#{section}.push.endpoints: must be shared, per-transmitter or both (value: '#{push.endpoints}')"
      end
      settings.check.each { |refused| failures << "#{section}.#{refused.setting}.#{refused.name}: #{refused.message}" }
      configured = configured_aliases
      event_actions.each_key do |event_type|
        next if Internal.names_event_type?(event_type.to_s, configured)

        # a mapping for nothing, without anybody noticing
        failures << "#{section}.event-actions.#{event_type}: is no event type: neither the URI of one nor an alias"
      end
      failures << "#{section}.http.timeout: must be positive" if http.timeout <= 0
      failures << "#{section}.http.max-response-size: must be positive" if http.max_response_size <= 0
      retries = http.retry
      if retries.max_retries.negative? || retries.initial_backoff.negative? || retries.max_backoff.negative?
        failures << "#{section}.http.retry: max-retries, initial-backoff and max-backoff must not be negative"
      end
      if dedup.enabled && (dedup.capacity < 1 || dedup.lease <= 0 || dedup.retention <= 0)
        failures << "#{section}.dedup: capacity must be at least 1, lease and retention positive"
      end
      failures << "#{section}.revocation.ttl: must be positive" if revocation.enabled && revocation.ttl <= 0
      unless EasySsf.valid_table_prefix?(data.table_prefix)
        failures <<
          "#{section}.data.table-prefix: may only consist of letters, digits, '_' and '.' " \
          "(value: '#{data.table_prefix}')"
      end
      if data.schema_initialization.nil?
        failures << "#{section}.data.initialize-schema: must be embedded, always or never"
      end
      return unless data.ack_retention <= 0 || data.ack_delete_batch_size < 1

      failures << "#{section}.data: ack-retention and ack-delete-batch-size must be positive"
    end
  end

  # The defaults of the receiver.
  def self.default_receiver_config
    ReceiverConfig.new
  end
end
