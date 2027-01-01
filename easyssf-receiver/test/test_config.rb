# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"
require "json"

# The port of Python's tests/test_config.py. from_mapping is from_hash and to_mapping is to_h here,
# the test names are the ones of the Python suite; its parametrized tests are loops.
class ConfigTest < Minitest::Test
  SECTION = EasySsf::CONFIGURATION_SECTION
  MINUTE = 60
  HOUR = 3600
  DAY = 86_400

  def default_receiver_config
    EasySsf.default_receiver_config
  end

  def test_validation_reports_every_failure
    config = default_receiver_config
    config.transmitter_issuer = "http://idp.example"
    config.push.endpoint_path = "ssf"
    config.dedup.capacity = 0
    config.oauth2.token_uri = "https://idp.example/token"
    config.set_validation.accepted_algorithms = ["HS256"]
    config.data.table_prefix = "bad prefix"
    config.data.initialize_schema = "sometimes"
    config.http.max_response_size = 0
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }
    message = raised.message

    %w[
      transmitter-issuer https expected-audience oauth2.client-id accepted-algorithms push.endpoint-path dedup
      data.table-prefix data.initialize-schema http.max-response-size
    ].each do |expected|
      assert_includes message, expected
    end
    assert_equal 9, raised.failures.length
    assert(raised.failures.all? { |failure| failure.start_with?("#{SECTION}.") })
    # poll without an endpoint
    poll = default_receiver_config
    poll.transmitter_issuer = "https://idp.example"
    poll.delivery_method = "poll"
    poll.expected_audience = "a"

    assert_match(/poll\.endpoint-url/, assert_raises(EasySsf::ConfigurationError) { poll.validate }.message)
    # a managed push stream needs the delivery endpoint
    managed = default_receiver_config
    managed.transmitter_issuer = "https://idp.example"
    managed.stream.management = EasySsf::STREAM_MANAGEMENT_RECEIVER

    assert_match(/push\.delivery-endpoint-url/, assert_raises(EasySsf::ConfigurationError) { managed.validate }.message)
  end

  def test_failed_validation_registers_no_alias_so_a_later_configuration_may_map_it_differently
    invalid = default_receiver_config
    invalid.transmitter_issuer = "https://idp.example"
    invalid.expected_audience = "app"
    invalid.event_aliases = { "PurityTestAlias" => "urn:acme:a" }
    invalid.push.endpoint_path = "no-slash"
    assert_raises(EasySsf::ConfigurationError) { invalid.validate }
    assert_equal "PurityTestAlias", EasySsf::EventTypes.resolve("PurityTestAlias"),
                 "a failed validation registered the alias"
    later = default_receiver_config
    later.transmitter_issuer = "https://idp.example"
    later.expected_audience = "app"
    later.event_aliases = { "PurityTestAlias" => "urn:acme:b" }
    later.validate

    refute EasySsf::EventTypes.alias?("PurityTestAlias"), "a passed validation registered the alias"
    EasySsf::EventTypes.register_alias("PurityTestAlias", "urn:acme:b")
    conflicting = default_receiver_config
    conflicting.transmitter_issuer = "https://idp.example"
    conflicting.expected_audience = "app"
    conflicting.event_aliases = { "PurityTestAlias" => "urn:acme:c" }
    raised = assert_raises(EasySsf::ConfigurationError) { conflicting.validate }
    assert_match(/event-aliases\.PurityTestAlias/, raised.message)
  end

  def test_validates_the_transmitters_under_their_own_prefix
    config = default_receiver_config
    config.transmitter_issuer = "https://idp.example"
    config.expected_audience = "app"
    config.transmitters = {
      "okta" => EasySsf::TransmitterConfig.new(transmitter_issuer: "https://idp.example", expected_audience: "app"),
      "default" => EasySsf::TransmitterConfig.new(transmitter_issuer: "https://idp.example", expected_audience: "app"),
      "" => EasySsf::TransmitterConfig.new(transmitter_issuer: "https://blank.example", delivery_method: "fax"),
      "weird" => EasySsf::TransmitterConfig.new(
        transmitter_issuer: "https://weird.example?x=1",
        transmitter_jwks_url: "http://keys.example/jwks",
        transmitter_metadata_url: "https://meta.example/#fragment",
        expected_audience: "app",
        oauth2: EasySsf.default_transmitter_config.oauth2
      )
    }
    config.transmitters["weird"].oauth2.client_authentication_method = "mtls"
    config.transmitters["weird"].set_validation.subject_compatibility = "loose"
    config.transmitters["weird"].poll.endpoint_url = "not-a-url"
    failures = assert_raises(EasySsf::ConfigurationError) { config.validate }.failures
    weird = "#{SECTION}.transmitters.weird"

    assert(failures.any? { |failure| failure.include?("transmitters.default: The transmitter named 'default'") })
    assert(failures.any? { |failure| failure.include?("transmitters: A transmitter under") })
    assert(failures.any? do |failure|
      failure.include?("The transmitters 'okta' and 'default' have the same issuer https://idp.example")
    end)
    assert(failures.any? do |failure|
      failure.start_with?("#{SECTION}.transmitters..delivery-method: must be push or poll")
    end)
    assert_includes failures, "#{weird}.transmitter-issuer: transmitter issuer must not have a query or fragment: " \
                              "https://weird.example (the rest of the URL is left out)"
    assert(failures.any? do |failure|
      failure.start_with?("#{weird}.transmitter-jwks-url: the JWK Set URL must use https")
    end)
    assert(failures.any? do |failure|
      failure.start_with?("#{weird}.transmitter-metadata-url: transmitter metadata URL must not have a fragment")
    end)
    assert(failures.any? { |failure| failure.include?("transmitters.weird.oauth2.client-authentication-method") })
    assert(failures.any? { |failure| failure.include?("transmitters.weird.set-validation.subject-compatibility") })
    assert(failures.any? do |failure|
      failure.start_with?(
        "#{weird}.poll.endpoint-url: the poll endpoint must be an absolute URI with a host"
      )
    end)
    # insecure http is accepted on loopback and with allow-insecure-http
    loopback = EasySsf::TransmitterConfig.new(transmitter_issuer: "http://localhost:8080/realms/test",
                                              expected_audience: "app")

    assert_empty loopback.validate("x")
    assert_empty EasySsf::TransmitterConfig.new(transmitter_issuer: "http://127.0.0.1:8080", expected_audience: "app")
                                           .validate("x")
    assert_empty EasySsf::TransmitterConfig.new(transmitter_issuer: "http://[::1]:8080", expected_audience: "app")
                                           .validate("x")
    refute_empty EasySsf::TransmitterConfig.new(transmitter_issuer: "http://127.attacker.example",
                                                expected_audience: "app").validate("x")
    insecure = EasySsf::TransmitterConfig.new(transmitter_issuer: "http://idp.example", expected_audience: "app")

    assert_equal(
      ["#{SECTION}.transmitters.x.transmitter-issuer: transmitter issuer must use https: http://idp.example"],
      insecure.validate("x")
    )
    insecure.allow_insecure_http = true

    assert_empty insecure.validate("x")
    assert_equal ["#{SECTION}.transmitter-issuer: The issuer of the SSF transmitter must be configured"],
                 EasySsf::TransmitterConfig.new.validate
  end

  def test_validation_of_the_receiver_sections
    config = default_receiver_config
    config.enabled = false
    config.validate
    config.enabled = true
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }

    assert_includes raised.message,
                    "transmitter-issuer: The issuer of the SSF transmitter must be configured, or transmitters under"
    config.transmitter_issuer = "https://idp.example"
    config.set_validation.allow_any_audience = true
    config.http.timeout = 0
    config.http.retry.max_retries = -1
    config.revocation.ttl = 0
    config.data.ack_delete_batch_size = 0
    config.dedup.enabled = false
    config.dedup.capacity = 0
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }

    assert_equal [
      "#{SECTION}.http.timeout: must be positive",
      "#{SECTION}.http.retry: max-retries, initial-backoff and max-backoff must not be negative",
      "#{SECTION}.revocation.ttl: must be positive",
      "#{SECTION}.data: ack-retention and ack-delete-batch-size must be positive"
    ], raised.failures
    poll = default_receiver_config
    poll.transmitter_issuer = "https://idp.example"
    poll.delivery_method = "poll"
    poll.stream.id = "given"
    poll.poll.long_polling = true
    poll.poll.long_polling_hold = 0
    raised = assert_raises(EasySsf::ConfigurationError) { poll.validate }

    assert_match(/poll: interval, long-polling-hold and rate-limit\.max-backoff must be positive/, raised.message)
    assert_predicate poll, :registers_stream?
    poll.poll.long_polling = false

    assert_empty poll.validate
  end

  def test_from_mapping_reports_values_of_the_wrong_type_through_validate
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => "https://idp.example",
        "expected-audience" => "app",
        "enabled" => "yes",
        "oauth2" => { "scopes" => "ssf.read", "client-id" => 7, "expiry-safety-window" => "soon" },
        "poll" => { "max-events" => "many", "interval" => true, "rate-limit" => "none" },
        "event-aliases" => { "A" => 1 },
        "transmitters" => {
          "okta" => "https://okta.example",
          "entra" => { "transmitter-issuer" => "https://entra.example", "expected-audience" => "app",
                       "stream" => ["x"] }
        },
        "http" => { "timeout" => nil }
      }
    )
    # the defaults are kept where the value did not fit
    assert config.enabled
    assert_empty config.oauth2.scopes
    assert_nil config.oauth2.client_id # absent is nil in Ruby, "" in Python
    assert_equal 100, config.poll.max_events
    assert_equal 10, config.poll.interval
    assert_equal 5, config.http.timeout
    assert_equal "https://entra.example", config.transmitters["entra"].transmitter_issuer
    refute config.transmitters.key?("okta")
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }
    # the values are printed as Ruby prints them (inspect), where Python has their repr
    duration = "must be a duration such as \"30s\", \"24h\" or a number of seconds"

    assert_equal [
      "#{SECTION}.oauth2.client-id: must be a string (value: 7)",
      "#{SECTION}.oauth2.scopes: must be a list of strings (value: \"ssf.read\")",
      "#{SECTION}.oauth2.expiry-safety-window: #{duration} (value: \"soon\")",
      "#{SECTION}.poll.interval: #{duration} (value: true)",
      "#{SECTION}.poll.max-events: must be an integer (value: \"many\")",
      "#{SECTION}.poll.rate-limit: must be a mapping (value: \"none\")",
      "#{SECTION}.enabled: must be true or false (value: \"yes\")",
      "#{SECTION}.event-aliases: must be a mapping of strings (value: #{{ "A" => 1 }.inspect})",
      "#{SECTION}.transmitters.okta: must be a mapping (value: \"https://okta.example\")",
      "#{SECTION}.transmitters.entra.stream: must be a mapping (value: [\"x\"])"
    ], raised.failures
    # binding failures are reported even when the receiver is disabled
    disabled = EasySsf::ReceiverConfig.from_hash({ "enabled" => false, "dedup" => { "capacity" => "lots" } })
    raised = assert_raises(EasySsf::ConfigurationError) { disabled.validate }

    assert_match(/dedup\.capacity: must be an integer/, raised.message)
    # Ruby only: what is not a Hash is the mistake of the programmer
    assert_raises(ArgumentError) { EasySsf::ReceiverConfig.from_hash(nil) }
    assert_raises(ArgumentError) { EasySsf::TransmitterConfig.new(issuer: "https://idp.example") }
  end

  def test_from_mapping_reports_unknown_keys_with_the_key_they_resemble
    # a typo would otherwise leave the push endpoint without the header it expects, silently
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => "https://idp.example",
        "expected-audience" => "app",
        "push" => { "expected-auth-headers" => "Bearer s3cr3t", "endpoint_path" => "/ssf/push" },
        "polling" => { "interval" => "10s" },
        "transmitters" => {
          "okta" => { "transmitter-issuer" => "https://okta.example", "exepcted-audience" => "app" }
        },
        "http" => { "retry" => { "max-retries" => 1, "jitter" => "none" } },
        "easyssf" => { "receiver" => {} }
      }
    )

    assert_nil config.push.expected_auth_header, "the misspelled key bound nothing"
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }

    assert_equal [
      "#{SECTION}.polling: unknown setting, did you mean 'poll'?",
      "#{SECTION}.easyssf: unknown setting",
      "#{SECTION}.push.expected-auth-headers: unknown setting, did you mean 'expected-auth-header'?",
      "#{SECTION}.transmitters.okta.exepcted-audience: unknown setting, did you mean 'expected-audience'?",
      "#{SECTION}.http.retry.jitter: unknown setting"
    ], raised.failures[0, 5]
    # and the consequence of the typo, which strict binding is there to explain
    assert raised.failures[5].start_with?("#{SECTION}.transmitters.okta.expected-audience: ")
    assert_equal 6, raised.failures.length
    # strict: false ignores them, as the Spring Boot, .NET and Go bindings do
    lenient = EasySsf::ReceiverConfig.from_hash(
      { "transmitter-issuer" => "https://idp.example", "expected-audience" => "app", "polling" => {} }, strict: false
    )

    assert_empty lenient.validate
    # the internal attribute is no setting
    assert_equal ["#{SECTION}.binding-failures: unknown setting"],
                 EasySsf::ReceiverConfig.from_hash({ "binding-failures" => ["x"] }).binding_failures
  end

  def test_parse_duration_rejects_what_is_not_a_duration
    ["", "   ", "abc", "10x", "1h30", "s", "-", "1..5s", "10 s", true, nil, [10], Float::NAN,
     Float::INFINITY].each do |text|
      assert_raises(ArgumentError, text.inspect) { EasySsf.parse_duration(text) }
    end
  end

  def test_parse_data_size_rejects_what_is_not_a_data_size
    ["", "MB", "-1MB", "4 MiB", "1.5MB", "9999999TB", -1, true, 1.5, nil].each do |text|
      assert_raises(ArgumentError, text.inspect) { EasySsf.parse_data_size(text) }
    end
  end

  def test_from_mapping_reports_a_malformed_data_size_through_validate
    config = EasySsf::ReceiverConfig.from_hash(
      { "transmitter-issuer" => "https://idp.example", "http" => { "max-response-size" => "4MiB" } }
    )
    raised = assert_raises(EasySsf::ConfigurationError) { config.validate }

    assert_match(/http\.max-response-size: must be a data size/, raised.message)
  end

  def test_config_binds_from_json_with_defaults_and_kebab_case_keys
    config = EasySsf::ReceiverConfig.from_hash(JSON.parse(<<~JSON))
      {
        "transmitter-issuer": "https://idp.example/realms/demo",
        "delivery-method": "poll",
        "event-aliases": {"AcmeLoginCfg": "https://events.acme.example/login"},
        "oauth2": {"token-uri": "https://idp.example/token", "client-id": "app", "client-secret": "secret",
                   "scopes": ["ssf.read"], "client-authentication-method": "post"},
        "stream": {"management": "receiver", "events-requested": ["CaepSessionRevoked"]},
        "poll": {"interval": "10s", "long-polling": true, "rate-limit": {"fallback-backoff": "2m"}},
        "set-validation": {"accepted-algorithms": ["RS256", "PS256"], "subject-compatibility": "legacy"},
        "dedup": {"lease": "90s"},
        "http": {"max-response-size": "1MB"},
        "revocation": {"ttl": "48h"},
        "session-termination": {"scim-attribute-claims": {"userName": "sub"}},
        "data": {"initialize-schema": "always", "table-prefix": "app.ssf_"},
        "transmitters": {"okta": {"transmitter-issuer": "https://okta.example", "expected-audience": "app"}}
      }
    JSON

    assert_same EasySsf::DeliveryMethod::POLL, config.delivery
    assert_equal ["ssf.read"], config.oauth2.scopes
    assert_equal true, config.oauth2.authenticates_with_request_body? # rubocop:disable Minitest/AssertTruthy
    assert_equal EasySsf::STREAM_MANAGEMENT_RECEIVER, config.stream.management
    assert_equal ["CaepSessionRevoked"], config.stream.events_requested
    assert_equal 10, config.poll.interval
    assert_equal true, config.poll.long_polling # rubocop:disable Minitest/AssertTruthy
    assert_equal 30, config.poll.long_polling_hold
    assert_equal false, config.poll.allow_empty_response # rubocop:disable Minitest/RefuteFalse
    assert_equal 2 * MINUTE, config.poll.rate_limit.fallback_backoff
    assert_equal %w[RS256 PS256], config.effective_accepted_algorithms
    assert_equal 90, config.dedup.lease
    assert_equal true, config.dedup.enabled # rubocop:disable Minitest/AssertTruthy
    assert_equal 1 << 20, config.http.max_response_size
    assert_equal 48 * HOUR, config.revocation.ttl
    assert_equal "/ssf/push", config.push.endpoint_path
    assert_equal "https://okta.example", config.transmitters["okta"].transmitter_issuer
    assert_equal "app", config.transmitters["okta"].expected_audience
    assert_same EasySsf::DeliveryMethod::PUSH, config.transmitters["okta"].delivery
    assert_equal 2, config.all_transmitters.length
    assert_equal [%w[userName sub]], config.session_termination.effective_scim_attribute_claims
    assert_equal "app.ssf_", config.data.table_prefix
    assert_equal "always", config.data.schema_initialization
    assert_same EasySsf::SubjectCompatibilityMode::LEGACY, config.subject_compatibility
    assert_empty config.binding_failures
    config.validate

    assert_equal "AcmeLoginCfg", EasySsf::EventTypes.resolve("AcmeLoginCfg"), "validate registers nothing"
    refute EasySsf::EventTypes.alias?("AcmeLoginCfg")
    assert_equal %w[default okta], config.transmitter_names
    assert_equal "https://idp.example/realms/demo", config.all_transmitters["default"].transmitter_issuer
  end

  def test_defaults_are_the_ones_of_the_java_starter
    config = default_receiver_config

    assert_equal true, config.enabled # rubocop:disable Minitest/AssertTruthy
    assert_equal "push", config.delivery_method
    assert_same EasySsf::DeliveryMethod::PUSH, config.delivery
    assert_equal "client_secret_basic", config.oauth2.client_authentication_method
    assert_equal false, config.oauth2.authenticates_with_request_body? # rubocop:disable Minitest/RefuteFalse
    assert_equal 30, config.oauth2.expiry_safety_window
    assert_equal "none", config.stream.management
    assert_equal true, config.poll.auto_startup # rubocop:disable Minitest/AssertTruthy
    assert_equal 10, config.poll.interval
    assert_equal 100, config.poll.max_events
    assert_equal 30, config.poll.long_polling_hold
    assert_equal 5 * MINUTE, config.poll.rate_limit.max_backoff
    assert_equal 2048, config.set_validation.min_rsa_key_size
    assert_equal true, config.set_validation.require_type_header # rubocop:disable Minitest/AssertTruthy
    assert_equal MINUTE, config.set_validation.clock_skew
    assert_same EasySsf::SubjectCompatibilityMode::STRICT, config.subject_compatibility
    assert_equal EasySsf::DEFAULT_ACCEPTED_ALGORITHMS, config.effective_accepted_algorithms
    assert_equal %w[RS256 RS384 RS512 PS256 PS384 PS512 ES384 ES512], config.effective_accepted_algorithms
    assert_empty config.subject_issuers
    assert_equal "/ssf/push", config.push.endpoint_path
    assert_equal EasySsf::PUSH_ENDPOINTS_SHARED, config.push.push_endpoints
    assert_equal EasySsf::CLIENT_SECRET_BASIC, config.oauth2.authentication_method
    assert_equal 5, config.http.timeout
    assert_equal 4 << 20, config.http.max_response_size
    assert_equal 2, config.http.retry.max_retries
    assert_in_delta 0.25, config.http.retry.initial_backoff
    assert_equal 5, config.http.retry.max_backoff
    assert_equal 10_000, config.dedup.capacity
    assert_equal 7 * DAY, config.dedup.retention
    assert_equal 60, config.dedup.lease
    assert_equal 24 * HOUR, config.revocation.ttl
    assert_equal true, config.session_termination.enabled # rubocop:disable Minitest/AssertTruthy
    assert_equal EasySsf::DEFAULT_SCIM_ATTRIBUTE_CLAIMS, config.session_termination.effective_scim_attribute_claims
    assert_equal "embedded", config.data.initialize_schema
    assert_equal "embedded", config.data.schema_initialization
    assert_equal "EASYSSF_", config.data.table_prefix
    assert_equal 15 * MINUTE, config.data.cleanup_interval
    assert_equal 7 * DAY, config.data.ack_retention
    assert_equal 100, config.data.ack_delete_batch_size
    assert_equal EasySsf::TransmitterConfig.new, EasySsf.default_transmitter_config
    assert_empty config.all_transmitters
    assert_empty config.transmitter_names
    refute_predicate config, :registers_stream?
    # absent is nil in Ruby, where Python has ""
    assert_nil config.transmitter_issuer
    assert_nil config.expected_audience
    assert_nil config.oauth2.client_secret
    assert_nil config.http.user_agent
    # two defaults do not share their sections
    refute_same default_receiver_config.oauth2, default_receiver_config.oauth2
    refute_same default_receiver_config.oauth2.scopes, default_receiver_config.oauth2.scopes
    refute_same default_receiver_config.transmitters, default_receiver_config.transmitters
  end

  def test_secrets_are_redacted_in_repr
    config = default_receiver_config
    config.oauth2.client_secret = "the-client-secret"
    config.transmitter_access_token = "the-access-token"
    config.push.expected_auth_header = "Bearer the-push-secret"
    config.headers = { "X-Api-Key" => "the-api-key" }
    config.transmitters["okta"] = EasySsf::TransmitterConfig.new(transmitter_access_token: "the-other-token")
    [config.inspect, config.to_s, config.pretty_inspect, config.all_transmitters.inspect, config.oauth2.to_s,
     config.default_transmitter.inspect].each do |text|
      refute_includes text, "the-client-secret"
      refute_includes text, "the-access-token"
      refute_includes text, "the-push-secret"
      refute_includes text, "the-api-key"
      refute_includes text, "the-other-token"
    end
    assert_includes config.inspect, "client_id"
  end

  def test_from_mapping_accepts_snake_case_keys_and_several_transmitters
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter_issuer" => "https://idp.example",
        "expected_audience" => "app",
        "allow_insecure_http" => true,
        "transmitter_access_token" => "token",
        "headers" => { "X-Tenant" => "acme" },
        "understood_subject_members" => %w[user device],
        "http" => { "timeout" => 15, "user_agent" => "app/1",
                    "retry" => { "max_retries" => 0, "initial_backoff" => "100ms" } },
        "poll" => { "initial_delay" => "1.5s", "max_events" => 5 },
        "transmitters" => {
          "okta" => { "transmitter_issuer" => "https://okta.example", "expected_audience" => "app" },
          "entra" => {
            "transmitter-issuer" => "https://entra.example",
            "delivery-method" => "poll",
            "poll" => { "endpoint-url" => "https://entra.example/poll", "long_polling" => true },
            "set_validation" => { "allow-any-audience" => true }
          }
        },
        "unknown-key" => { "ignored" => true },
        "data" => { "enabled" => false, "unknown" => 1 }
      },
      strict: false # the unknown keys are ignored, as the Go binding does
    )

    assert_equal "https://idp.example", config.transmitter_issuer
    assert_equal true, config.allow_insecure_http # rubocop:disable Minitest/AssertTruthy
    assert_equal "token", config.transmitter_access_token
    assert_equal({ "X-Tenant" => "acme" }, config.headers)
    assert_equal %w[user device], config.understood_subject_members
    assert_equal 15, config.http.timeout
    assert_equal "app/1", config.http.user_agent
    assert_equal 0, config.http.retry.max_retries
    assert_in_delta 0.1, config.http.retry.initial_backoff, 1e-12
    assert_equal 5, config.http.retry.max_backoff
    assert_in_delta 1.5, config.poll.initial_delay, 1e-12
    assert_equal 5, config.poll.max_events
    assert_equal false, config.data.enabled # rubocop:disable Minitest/RefuteFalse
    assert_equal %w[default entra okta], config.transmitter_names
    entra = config.transmitters["entra"]

    assert_same EasySsf::DeliveryMethod::POLL, entra.delivery
    assert_equal "https://entra.example/poll", entra.poll.endpoint_url
    assert_equal true, entra.poll.long_polling # rubocop:disable Minitest/AssertTruthy
    assert_equal 30, entra.poll.long_polling_hold
    assert_equal true, entra.set_validation.allow_any_audience # rubocop:disable Minitest/AssertTruthy
    assert_equal false, entra.allow_insecure_http # rubocop:disable Minitest/RefuteFalse
    assert_equal "https://okta.example", config.transmitters["okta"].transmitter_issuer
    config.validate

    assert_same config.headers, config.all_transmitters["default"].headers
    assert_instance_of EasySsf::TransmitterConfig, config.all_transmitters["default"]
    assert_equal default_receiver_config, EasySsf::ReceiverConfig.from_hash({})
    # Ruby only: Symbol keys, as a Hash written in code or YAML with symbolized names has them
    symbols = EasySsf::ReceiverConfig.from_hash(
      {
        transmitter_issuer: "https://idp.example",
        "expected-audience": "app",
        poll: { max_events: 5, "rate-limit": { max_backoff: "1m" } },
        headers: { "X-Tenant": "acme" },
        transmitters: { okta: { transmitter_issuer: "https://okta.example", expected_audience: "app" } }
      }
    )

    assert_empty symbols.binding_failures
    assert_equal "https://idp.example", symbols.transmitter_issuer
    assert_equal "app", symbols.expected_audience
    assert_equal 5, symbols.poll.max_events
    assert_equal 60, symbols.poll.rate_limit.max_backoff
    assert_equal({ "X-Tenant" => "acme" }, symbols.headers)
    assert_equal "https://okta.example", symbols.transmitters["okta"].transmitter_issuer
    # Ruby only: an empty value of a setting without a default is absent
    assert_nil EasySsf::ReceiverConfig.from_hash({ "expected-audience" => "" }).expected_audience
    assert_equal "", EasySsf::ReceiverConfig.from_hash({ "data" => { "table-prefix" => "" } }).data.table_prefix
  end

  def test_to_mapping_round_trips_through_from_mapping
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => "https://idp.example/realms/demo",
        "delivery-method" => "poll",
        "event-aliases" => { "AcmeLoginRt" => "https://events.acme.example/login" },
        "oauth2" => {
          "token-uri" => "https://idp.example/token",
          "client-id" => "app",
          "client-secret" => "secret",
          "scopes" => ["ssf.read"]
        },
        "stream" => {
          "management" => "receiver",
          "events-requested" => ["CaepSessionRevoked"],
          "delete-on-shutdown" => true
        },
        "poll" => { "interval" => "1h30m", "long-polling" => true, "rate-limit" => { "fallback-backoff" => "2m" } },
        "http" => { "retry" => { "initial-backoff" => "250ms" } },
        "set-validation" => {
          "accepted-algorithms" => %w[RS256 PS256],
          "subject-compatibility" => "legacy",
          "clock-skew" => 90
        },
        "dedup" => { "lease" => "90s" },
        "session-termination" => { "scim-attribute-claims" => { "userName" => "sub" } },
        "transmitters" => {
          "okta" => {
            "transmitter-issuer" => "https://okta.example",
            "expected-audience" => "app",
            "headers" => { "X-Api-Key" => "k" }
          }
        }
      }
    )

    assert_empty config.binding_failures
    mapping = config.to_h

    assert_equal "https://idp.example/realms/demo", mapping["transmitter-issuer"]
    assert_equal "1h30m0s", mapping["poll"]["interval"]
    assert_equal "2m0s", mapping["poll"]["rate-limit"]["fallback-backoff"]
    assert_equal "0s", mapping["poll"]["initial-delay"]
    assert_equal "250ms", mapping["http"]["retry"]["initial-backoff"]
    assert_equal "1m30s", mapping["set-validation"]["clock-skew"]
    assert_equal "168h0m0s", mapping["dedup"]["retention"]
    assert_equal({ "X-Api-Key" => "k" }, mapping["transmitters"]["okta"]["headers"])
    assert_equal "10s", mapping["transmitters"]["okta"]["poll"]["interval"]
    refute mapping.key?("binding-failures")
    refute mapping.key?("binding_failures")
    assert(mapping.keys.none? { |key| key.include?("_") })
    assert_equal config, EasySsf::ReceiverConfig.from_hash(mapping)
    assert_empty EasySsf::ReceiverConfig.from_hash(mapping).binding_failures
    assert_equal config, EasySsf::ReceiverConfig.from_hash(JSON.parse(JSON.generate(mapping)))
    assert_equal true, default_receiver_config.to_h["enabled"] # rubocop:disable Minitest/AssertTruthy
    assert_equal default_receiver_config, EasySsf::ReceiverConfig.from_hash(default_receiver_config.to_h)
    # Ruby only: the enumerations are accepted where their names are, and written as their names
    typed = EasySsf::TransmitterConfig.new(delivery_method: EasySsf::DeliveryMethod::POLL)
    typed.set_validation.subject_compatibility = EasySsf::SubjectCompatibilityMode::LEGACY

    assert_equal "poll", typed.to_h["delivery-method"]
    assert_equal "legacy", typed.to_h["set-validation"]["subject-compatibility"]
    refute_equal config, EasySsf::ReceiverConfig.from_hash(mapping.merge("enabled" => false))
  end

  def test_parse_duration
    [
      ["30s", 30],
      ["24h", 24 * HOUR],
      ["1h30m", 5400],
      ["1h30m15s", 5415],
      ["250ms", 0.25],
      ["1.5s", 1.5],
      ["-1.5h", -5400],
      ["+2m", 120],
      ["100us", 0.0001],
      ["100µs", 0.0001],
      ["1000ns", 0.000001],
      [" 10s ", 10],
      ["0", 0],
      ["90", 90],
      ["1.5", 1.5],
      [90, 90],
      [0.25, 0.25],
      [7, 7] # Python: a timedelta is returned as is; a duration is a number of seconds here
    ].each do |text, expected|
      parsed = EasySsf.parse_duration(text)

      assert_equal expected, parsed, text.inspect
      assert_equal expected.class, parsed.class, "#{text.inspect}: whole seconds are an Integer, fractions a Float"
    end
  end

  def test_format_duration_is_read_back_by_parse_duration
    [0, 30, 24 * HOUR, 5400, 0.25, 1.5, -5400.0, 0.0001, 7 * DAY, 5 * MINUTE, 0.000001].each do |duration|
      text = EasySsf.format_duration(duration)

      assert_equal duration, EasySsf.parse_duration(text), text
      refute_includes text, "_"
      assert_equal text.strip, text
    end
  end

  def test_format_duration_prints_like_go
    assert_equal "0s", EasySsf.format_duration(0)
    assert_equal "1m30s", EasySsf.format_duration(90)
    assert_equal "1h0m0s", EasySsf.format_duration(HOUR)
    assert_equal "1h30m0s", EasySsf.format_duration(5400)
    assert_equal "250ms", EasySsf.format_duration(0.25)
    assert_equal "1.5s", EasySsf.format_duration(1.5)
    assert_equal "-1h30m0s", EasySsf.format_duration(-1.5 * HOUR)
    assert_equal "100us", EasySsf.format_duration(0.0001)
  end

  def test_data_size_binds_like_springs_data_size
    [
      ["4MB", 4 << 20],
      ["512kb", 512 << 10],
      [" 1 GB ", 1 << 30],
      ["10B", 10],
      ["1048576", 1 << 20],
      ["0", 0],
      [2048, 2048]
    ].each do |text, expected|
      assert_equal expected, EasySsf.parse_data_size(text), text.inspect
      assert_equal expected, EasySsf::DataSize.parse(text), text.inspect
    end
  end

  def test_format_data_size_prints_like_go
    assert_equal "4MB", EasySsf.format_data_size(4 << 20)
    assert_equal "1536B", EasySsf.format_data_size(1536)
    assert_equal "1536KB", EasySsf.format_data_size(1536 << 10)
    assert_equal "0B", EasySsf.format_data_size(0)
    assert_equal 1536 << 10, EasySsf.parse_data_size(EasySsf.format_data_size(1536 << 10))
  end

  def test_valid_table_prefix
    assert EasySsf.valid_table_prefix?("EASYSSF_")
    assert EasySsf.valid_table_prefix?("app.ssf_")
    assert EasySsf.valid_table_prefix?("")
    refute EasySsf.valid_table_prefix?("bad prefix")
    refute EasySsf.valid_table_prefix?("app-ssf")
    refute EasySsf.valid_table_prefix?("schéma.")
    refute EasySsf.valid_table_prefix?("prefix\n")
  end

  def test_schema_initialization_and_other_open_names_are_case_and_space_tolerant
    config = EasySsf.default_transmitter_config
    config.delivery_method = " Poll "

    assert_same EasySsf::DeliveryMethod::POLL, config.delivery
    config.delivery_method = ""

    assert_same EasySsf::DeliveryMethod::PUSH, config.delivery
    config.delivery_method = "fax"

    assert_nil config.delivery
    # Ruby only: the enumeration and its Symbol are accepted as well
    config.delivery_method = EasySsf::DeliveryMethod::POLL

    assert_same EasySsf::DeliveryMethod::POLL, config.delivery
    config.delivery_method = :poll

    assert_same EasySsf::DeliveryMethod::POLL, config.delivery
    config.set_validation.subject_compatibility = " LEGACY"

    assert_same EasySsf::SubjectCompatibilityMode::LEGACY, config.subject_compatibility
    config.set_validation.subject_compatibility = ""

    assert_same EasySsf::SubjectCompatibilityMode::STRICT, config.subject_compatibility
    config.set_validation.subject_compatibility = "loose"

    assert_nil config.subject_compatibility
    config.oauth2.client_authentication_method = "Basic"

    assert_equal false, config.oauth2.authenticates_with_request_body? # rubocop:disable Minitest/RefuteFalse
    config.oauth2.client_authentication_method = "CLIENT_SECRET_POST"

    assert_equal true, config.oauth2.authenticates_with_request_body? # rubocop:disable Minitest/AssertTruthy
    config.oauth2.client_authentication_method = ""

    assert_equal false, config.oauth2.authenticates_with_request_body? # rubocop:disable Minitest/RefuteFalse
    config.oauth2.client_authentication_method = "mtls"

    assert_nil config.oauth2.authenticates_with_request_body?
    data = default_receiver_config.data
    data.initialize_schema = " Never "

    assert_equal "never", data.schema_initialization
    data.initialize_schema = ""

    assert_equal "embedded", data.schema_initialization
    data.initialize_schema = "sometimes"

    assert_nil data.schema_initialization
    termination = default_receiver_config.session_termination
    termination.scim_attribute_claims = { "userName" => "preferred_username", "externalId" => "sub" }

    assert_equal [%w[externalId sub], %w[userName preferred_username]], termination.effective_scim_attribute_claims
  end

  def test_new_settings_bind_from_json
    config = EasySsf::ReceiverConfig.from_hash(JSON.parse(<<~JSON))
      {
        "transmitter-issuer": "https://ssf.example",
        "subject-issuers": ["https://idp.example"],
        "expected-audience": "https://app.example",
        "poll": {"allow-empty-response": true},
        "push": {"endpoints": "both"},
        "oauth2": {"token-uri": "https://idp.example/token", "client-id": "app",
            "client-authentication-method": "private-key-jwt",
            "private-key-jwt": {"private-key": "file:/etc/ssf/receiver.key", "private-key-password": "pw",
                "key-id": "k1", "algorithm": "PS256", "audience": "https://idp.example"},
            "client-assertion": {"file": "/var/run/secrets/tokens/ssf"}}
      }
    JSON
    config.validate

    assert_equal ["https://idp.example"], config.subject_issuers
    assert_equal true, config.poll.allow_empty_response # rubocop:disable Minitest/AssertTruthy
    assert_equal EasySsf::PUSH_ENDPOINTS_BOTH, config.push.push_endpoints
    assert_equal EasySsf::PRIVATE_KEY_JWT, config.oauth2.authentication_method
    jwt = config.oauth2.private_key_jwt

    assert_equal ["k1", "PS256", "https://idp.example"], [jwt.key_id, jwt.algorithm, jwt.audience]
    assert_equal "pw", jwt.private_key_password
    assert_equal "/var/run/secrets/tokens/ssf", config.oauth2.client_assertion.file
    # neither the key nor its password shows
    refute_includes config.inspect, "receiver.key"
    refute_includes config.inspect, '"pw"'
    assert_equal config.oauth2, EasySsf::ReceiverConfig.from_hash(config.to_h).oauth2
    {
      "" => EasySsf::CLIENT_SECRET_BASIC, "basic" => EasySsf::CLIENT_SECRET_BASIC,
      "POST" => EasySsf::CLIENT_SECRET_POST, "client_secret_post" => EasySsf::CLIENT_SECRET_POST,
      "private_key_jwt" => EasySsf::PRIVATE_KEY_JWT, "client-assertion" => EasySsf::CLIENT_ASSERTION,
      "tls-client-auth" => EasySsf::TLS_CLIENT_AUTH, "self_signed_tls_client_auth" => EasySsf::TLS_CLIENT_AUTH
    }.each do |name, expected|
      assert_equal expected, EasySsf::OAuth2Config.new(client_authentication_method: name).authentication_method, name
    end
    # without a secret: tls-client-auth needs the client id, client-assertion not even that
    config.oauth2.client_authentication_method = "tls-client-auth"
    config.oauth2.client_id = nil

    assert_match(/oauth2\.client-id/, assert_raises(EasySsf::ConfigurationError) { config.validate }.message)
    config.oauth2.client_authentication_method = "client-assertion"
    config.validate
    config.oauth2.client_authentication_method = "none"

    assert_match(/client-authentication-method/, assert_raises(EasySsf::ConfigurationError) { config.validate }.message)
  end

  # EdDSA is no algorithm of this port, so it is refused like HS256.
  def test_private_key_jwt_needs_a_key_and_an_rsa_or_ecdsa_algorithm
    config = default_receiver_config
    config.transmitter_issuer = "https://ssf.example"
    config.expected_audience = "https://app.example"
    config.oauth2.token_uri = "https://idp.example/token"
    config.oauth2.client_id = "app"
    config.oauth2.client_authentication_method = "private-key-jwt"

    assert_match(/oauth2\.private-key-jwt\.private-key/,
                 assert_raises(EasySsf::ConfigurationError) { config.validate }.message)
    config.oauth2.private_key_jwt.private_key = "/etc/ssf/receiver.key"
    config.validate
    %w[HS256 EdDSA none].each do |algorithm|
      config.oauth2.private_key_jwt.algorithm = algorithm

      assert_match(/oauth2\.private-key-jwt\.algorithm/,
                   assert_raises(EasySsf::ConfigurationError) { config.validate }.message, algorithm)
    end
  end

  def test_push_endpoints_are_shared_per_transmitter_or_both
    config = default_receiver_config
    config.transmitter_issuer = "https://ssf.example"
    config.expected_audience = "https://app.example"
    {
      "" => EasySsf::PUSH_ENDPOINTS_SHARED, "shared" => EasySsf::PUSH_ENDPOINTS_SHARED,
      "PER_TRANSMITTER" => EasySsf::PUSH_ENDPOINTS_PER_TRANSMITTER,
      "per-transmitter" => EasySsf::PUSH_ENDPOINTS_PER_TRANSMITTER, " Both " => EasySsf::PUSH_ENDPOINTS_BOTH
    }.each do |name, expected|
      config.push.endpoints = name

      assert_equal expected, config.push.push_endpoints, name
      config.validate
    end
    config.push.endpoints = "each"

    assert_match(/push\.endpoints/, assert_raises(EasySsf::ConfigurationError) { config.validate }.message)
  end
end
