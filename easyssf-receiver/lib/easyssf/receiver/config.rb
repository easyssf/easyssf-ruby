# frozen_string_literal: true

# The configuration of the receiver: the keys of the Spring Boot starter and the .NET options in
# kebab-case under <tt>easyssf.receiver</tt>, as in the Go, Rust and Python ports. A tree of plain
# objects with the defaults of the Java starter; EasySsf::ReceiverConfig.from_hash binds it from
# any Hash (a parsed YAML or JSON file) and EasySsf::ReceiverConfig#validate reports every failure
# at once without changing anything. Durations are Numeric seconds bound from <tt>"30s"</tt>,
# <tt>"24h"</tt>, <tt>"1h30m"</tt> or a bare number of seconds; data sizes are Integer bytes bound
# from <tt>"4MB"</tt>, <tt>"512KB"</tt> or a bare number of bytes.

require_relative "config/constants"
require_relative "config/units"
require_relative "config/section"
require_relative "config/transmitter"

module EasySsf
  # The retries of calls to the transmitter, see +RetryOptions+.
  class RetryConfig < Internal::ConfigSection
    # How many times a failed call is tried again, 2 by default; 0 never.
    setting :max_retries, :integer, 2
    # The delay before the first retry, a quarter of a second by default; it doubles with every retry.
    setting :initial_backoff, :duration, 0.25
    # The longest delay between two tries, also for a +Retry-After+ header, 5 seconds by default.
    setting :max_backoff, :duration, 5
  end

  # The calls to the transmitter.
  class HttpConfig < Internal::ConfigSection
    # How long a call to the transmitter waits for its response, 5 seconds by default. A long poll
    # waits for its hold time plus a margin regardless.
    setting :timeout, :duration, 5
    # The +User-Agent+ header to send with calls to the transmitter; the one of Faraday when +nil+.
    setting :user_agent, :string
    # The largest response body accepted from the transmitter in bytes, 4MB by default; a larger
    # response fails the call as if the transmitter were unavailable instead of being buffered.
    # Metadata, JWK Sets, stream configurations and poll responses stay far below it.
    setting :max_response_size, :data_size, 4 << 20
    # How a management, metadata or JWK Set call that fails with a connection error or 408, 429,
    # 500, 502, 503 or 504 is tried again, a RetryConfig. Poll requests are not retried, the
    # poller has its interval.
    setting :retry, RetryConfig
  end

  # The de-duplication of SETs by +jti+.
  class DedupConfig < Internal::ConfigSection
    # Whether SETs that were already processed are skipped.
    setting :enabled, :boolean, true
    # The number of SET identifiers the in-memory store remembers.
    setting :capacity, :integer, 10_000
    # How long a durable store remembers a processed SET, 7 days by default. Has to cover the time
    # the transmitter keeps trying to deliver a SET.
    setting :retention, :duration, 7 * 86_400
    # How long a SET counts as being handled by the instance that claimed it without renewing the
    # claim, which it does every third of this time while its handlers run; a minute by default.
    setting :lease, :duration, 60
  end

  # The revocation of tokens and sessions by security events.
  class RevocationConfig < Internal::ConfigSection
    # Whether revocations are recorded.
    setting :enabled, :boolean, true
    # The event types (alias or URI) that revoke the session they name, or all tokens of the user
    # issued up to the event if they name none; +CaepSessionRevoked+ when empty.
    setting :session_event_types, :strings
    # The event types (alias or URI) that revoke all tokens of the user they name; none by default.
    setting :user_event_types, :strings
    # How long a revocation is remembered, at least the maximum lifetime of the access tokens and
    # sessions it guards; 24 hours by default.
    setting :ttl, :duration, 86_400
  end

  # The termination of server-side sessions by security events, through the +SessionTerminator+
  # given to the receiver. Without one, nothing is terminated.
  class SessionTerminationConfig < Internal::ConfigSection
    # Whether local sessions are terminated when a matching event is received and a session
    # terminator is given.
    setting :enabled, :boolean, true
    # The event types (alias or URI) that terminate the sessions identified by the event's subject
    # (session id and / or user); +CaepSessionRevoked+ when empty.
    setting :session_event_types, :strings
    # The event types (alias or URI) that terminate all sessions of the user identified by the
    # event's subject; +CaepCredentialChange+ when empty.
    setting :user_event_types, :strings
    # The attributes of the +scim+ subject of a SCIM Event (RFC 9967) and the claim of the
    # logged-in user each is compared with, e.g. <tt>externalId: sub</tt>;
    # DEFAULT_SCIM_ATTRIBUTE_CLAIMS when empty.
    setting :scim_attribute_claims, :string_map

    # The attribute-claim pairs a +scim+ subject is matched by: the configured ones, sorted by
    # attribute, or DEFAULT_SCIM_ATTRIBUTE_CLAIMS if none are configured.
    def effective_scim_attribute_claims
      return DEFAULT_SCIM_ATTRIBUTE_CLAIMS.dup if scim_attribute_claims.nil? || scim_attribute_claims.empty?

      scim_attribute_claims.map { |attribute, claim| [attribute.to_s, claim] }.sort
    end
  end

  # The database stores, which keep processed SETs, revocations and the acknowledgements a poller
  # owes in the database of the application, shared by all its instances.
  class DataConfig < Internal::ConfigSection
    # Whether the database stores are used. +false+ keeps the state of the receiver in memory
    # although the stores were added, for example in a test environment.
    setting :enabled, :boolean, true
    # When to create the tables if they do not exist: +embedded+ (the default), +always+ or +never+.
    setting :initialize_schema, :string, SCHEMA_EMBEDDED
    # The prefix of the names of the tables, +EASYSSF_+ by default. Letters, digits, +_+ and
    # <tt>.</tt> (for a schema) only.
    setting :table_prefix, :string, "EASYSSF_"
    # How often expired rows are purged. The stores also purge when they are written to; zero
    # turns the periodic cleanup off. 15 minutes by default.
    setting :cleanup_interval, :duration, 900
    # How long the store keeps an acknowledgement a polling receiver owes its transmitter if no
    # poll request manages to deliver it. 7 days by default.
    setting :ack_retention, :duration, 7 * 86_400
    # How many acknowledgements one +DELETE+ of the store removes at once; databases limit the
    # parameters of a statement. 100 by default.
    setting :ack_delete_batch_size, :integer, 100

    # The configured mode, one of SCHEMA_EMBEDDED, SCHEMA_ALWAYS and SCHEMA_NEVER; +nil+ for an
    # unknown name.
    def schema_initialization
      mode = initialize_schema.to_s.strip.downcase
      return SCHEMA_EMBEDDED if mode.empty?

      [SCHEMA_EMBEDDED, SCHEMA_ALWAYS, SCHEMA_NEVER].find { |known| known == mode }
    end
  end

  # The configuration of the receiver, bound from <tt>easyssf.receiver</tt>. The settings of the
  # default transmitter sit directly under it (the inherited settings), further transmitters
  # under +transmitters+.
  #
  #   config = EasySsf::ReceiverConfig.from_hash(YAML.safe_load_file("ssf.yml").dig("easyssf", "receiver"))
  #   config.validate
  class ReceiverConfig < TransmitterConfig
    # Whether the SSF receiver is enabled.
    setting :enabled, :boolean, true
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
    # +name+ is unused, the signature of TransmitterConfig#validate; the default transmitter is
    # checked under its own name.
    #
    # Raises ConfigurationError with every failure, each prefixed with the key of the setting.
    def validate(_name = DEFAULT_TRANSMITTER_NAME)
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
      transmitter_names.each do |name|
        transmitter = all[name]
        if Claims.blank?(name.to_s)
          failures << "#{section}.transmitters: A transmitter under #{section}.transmitters needs a name"
        end
        failures.concat(transmitter.validate(name))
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
      event_aliases.each do |name, uri|
        EventTypes.check_alias(name, uri)
      rescue ArgumentError => e
        failures << "#{section}.event-aliases.#{name}: #{e.message}"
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

  # The defaults of a transmitter, the ones of the Java starter.
  def self.default_transmitter_config
    TransmitterConfig.new
  end

  # The defaults of the receiver.
  def self.default_receiver_config
    ReceiverConfig.new
  end
end
