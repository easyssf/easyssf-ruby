# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "easy_ssf/receiver"
require "easy_ssf/rack"
require "easy_ssf/testing"

# The configured receiver: +SsfReceiverOptionsValidator+, +SsfTransmitterFactory+ and the hosting
# integration tests of the .NET port, +receiver/receiver_test.go+ of the Go port,
# +tests/test_receiver.py+ of the Python port. The two tests of the configuration alone are in
# +test_config.rb+.
#
# Python's <tt>async with receiver:</tt> is Receiver#run, +aclose+ is Receiver#close. A
# <tt>Faraday::Connection</tt> has no +is_closed+: where a Python test asks whether a client was
# closed, the test here counts the calls of its +close+.
class ReceiverTest < Minitest::Test
  include EasySsf
  include EasySsf::Testing::Waiting

  TestTransmitter = EasySsf::Testing::TestTransmitter
  MetadataLocation = EasySsf::Testing::MetadataLocation
  ACCESS_TOKEN = EasySsf::Testing::ACCESS_TOKEN
  AUDIENCE = EasySsf::Testing::AUDIENCE
  CLIENT_ID = EasySsf::Testing::CLIENT_ID
  CLIENT_SECRET = EasySsf::Testing::CLIENT_SECRET
  SECRET = "Bearer s3cr3t"

  # Counts the SETs it handled.
  class Recorder
    def initialize
      @lock = Mutex.new
      @count = 0
    end

    def handle(_context)
      @lock.synchronize { @count += 1 }
    end

    def count
      @lock.synchronize { @count }
    end
  end

  def alice(transmitter)
    Subjects.iss_sub(transmitter.issuer, "alice")
  end

  def push_config(transmitter)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = SECRET
    config
  end

  # A configuration with three polling transmitters, +a+, +b+ and +c+.
  def polling_config(*transmitters)
    config = EasySsf.default_receiver_config
    %w[a b c].zip(transmitters).each do |name, transmitter|
      polling = TransmitterConfig.new(
        transmitter_issuer: transmitter.issuer, expected_audience: AUDIENCE, delivery_method: "poll",
        transmitter_access_token: ACCESS_TOKEN
      )
      polling.poll.endpoint_url = transmitter.poll_url
      config.transmitters[name] = polling
    end
    config
  end

  def three_transmitters
    [TestTransmitter.new, TestTransmitter.new(host: "two.example"), TestTransmitter.new(host: "three.example")]
  end

  # A receiver that keeps the expected warnings and failures out of the output of the tests.
  def receiver(config, **)
    Receiver.new(config, logger: Logger.new(File::NULL), **)
  end

  # Counts the calls of the +close+ of a connection, which still closes.
  def count_closes(client)
    closes = []
    client.define_singleton_method(:close) do
      closes << true
      super()
    end
    closes
  end

  def test_builds_a_push_receiver_and_handles_sets_end_to_end
    transmitter = TestTransmitter.new
    recorder = Recorder.new
    receiver = receiver(push_config(transmitter), http_client: transmitter.client,
                                                  handlers: [EasySsf.for_event("CaepSessionRevoked", recorder)])
    receiver.run do
      assert_predicate receiver, :started?
      assert_equal "/ssf/push", receiver.push_endpoint_path
      assert_equal 1, receiver.transmitters.size
      push = receiver.push_handler
      encoded_set = transmitter.set("CaepSessionRevoked",
                                    Subjects.complex_subject(user: alice(transmitter), session: Subjects.opaque("s1")))

      assert_equal 401, push.handle("", encoded_set).status
      assert_equal 202, push.handle(SECRET, encoded_set).status
      assert_equal 1, recorder.count, "handled"
      # the built-in revocation handler filled the store
      token = TokenClaims.new(issuer: transmitter.issuer, subject: "alice", session_id: "s1", issued_at: Time.now.utc)

      assert EasySsf.revoked?(receiver.token_revocation_store, token), "revoked"
      # a duplicate is accepted but not handled again
      assert_equal 202, push.handle(SECRET, encoded_set).status
      assert_equal 1, recorder.count, "duplicate"
      health = receiver.health

      assert_same HealthStatus::HEALTHY, health.status
      assert_equal "push", health.transmitters[0].delivery
      assert health.transmitters[0].metadata_resolved
      assert_equal "default", health.to_mapping["transmitters"][0]["name"]
      assert_equal "healthy", health.to_mapping["status"]
    end

    refute_predicate receiver, :started?
    refute_nil receiver.jti_dedup_store
    assert_instance_of InMemoryPollAckStore, receiver.poll_ack_store
    refute_nil receiver.config
    refute_nil receiver.processor
    assert_same transmitter.client, receiver.http_client, "the application's client is used as it is"
  end

  def test_health_is_degraded_until_the_transmitter_was_reached
    transmitter = TestTransmitter.with_metadata(MetadataLocation::NONE)
    receiver = receiver(push_config(transmitter), http_client: transmitter.client)
    health = receiver.health

    assert_instance_of ReceiverHealth, health
    assert_same HealthStatus::DEGRADED, health.status
    assert_equal "No contact with an SSF transmitter yet", health.description
    refute health.transmitters[0].metadata_resolved
    assert_equal "default", health.transmitters[0].name
    # a SET cannot be verified without the keys: 503, the transmitter delivers it again
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 503, receiver.push_handler.handle(SECRET, encoded_set).status
  end

  def test_polling_receiver_registers_its_stream_and_polls
    transmitter = TestTransmitter.new
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.delivery_method = "poll"
    config.oauth2 = OAuth2Config.new(token_uri: transmitter.token_url, client_id: CLIENT_ID,
                                     client_secret: CLIENT_SECRET)
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.poll.interval = 0.1
    recorder = Recorder.new
    receiver = receiver(config, http_client: transmitter.client, handlers: [recorder])
    receiver.start
    begin
      eventually(what: "the stream") { !transmitter.streams.empty? }
      stream = transmitter.streams[0]

      assert_equal POLL_URI, Claims.string_member(Claims.object_member(stream, "delivery"), "method"), "poll stream"
      # the audience of the stream is the audience the verifier expects
      claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
      claims["aud"] = Claims.audiences(stream["aud"])[0]
      transmitter.queue_set(transmitter.sign_set(claims))
      eventually(what: "the SET") { recorder.count == 1 }
      eventually(what: "the acknowledgement") { transmitter.acknowledged_sets.size == 1 }
      # a SET for another audience is reported
      transmitter.queue_set(transmitter.set("CaepSessionRevoked", Subjects.iss_sub(transmitter.issuer, "bob")))
      eventually(what: "the error report") { transmitter.reported_errors.size == 1 }

      assert_equal "invalid_audience", transmitter.reported_errors[0].code
      health = receiver.health

      assert_same HealthStatus::HEALTHY, health.status, health.inspect
      assert_equal "In contact with the SSF transmitter(s)", health.description
      assert_equal "poll", health.transmitters[0].delivery
      refute_nil health.transmitters[0].stream_id
      refute_nil health.transmitters[0].last_successful_poll_at
      assert health.to_mapping["transmitters"][0].key?("lastSuccessfulPollAt")
    ensure
      receiver.stop
    end
    poller = receiver.transmitters[0].poller

    refute_predicate poller, :running?, "stopped"
  end

  def test_sets_are_left_for_redelivery_until_the_stream_tells_the_audience
    transmitter = TestTransmitter.new
    transmitter.set_available(false)
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.transmitter_access_token = ACCESS_TOKEN
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    receiver = receiver(config, http_client: transmitter.client)
    push = receiver.push_handler
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 503, push.handle("", encoded_set).status, "the stream is not registered yet"
    transmitter.set_available(true)
    receiver.run do
      # the Python test waits for the stream at the transmitter; here the registrar runs on a
      # thread of its own, and the transmitter knows the stream a moment before the receiver does
      eventually(what: "the stream") { !receiver.transmitters[0].stream.configuration.nil? }

      assert_equal 400, push.handle("", encoded_set).status, "wrong audience now that the stream tells it"
      claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
      claims["aud"] = Claims.audiences(transmitter.streams[0]["aud"])[0]

      assert_equal 202, push.handle("", transmitter.sign_set(claims)).status, "accepted"
    end
  end

  def test_customizer_replaces_parts_before_the_transmitter_is_built
    transmitter = TestTransmitter.new
    seen = []
    customize = lambda do |built|
      seen << built.name
      built.push_authorization_header = "Bearer custom"
    end
    receiver = receiver(push_config(transmitter), http_client: transmitter.client,
                                                  transmitter_customizers: [customize])

    assert_equal ["default"], seen
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))

    assert_equal 202, receiver.push_handler.handle("Bearer custom", encoded_set).status, "custom header"
  end

  # A verifier of an application around the one of the receiver.
  class Wrapping
    include EasySsf::Verifier

    def initialize(inner)
      @inner = inner
    end

    def verify(encoded_set)
      @inner.verify(encoded_set)
    end
  end

  def test_set_older_than_the_configuration_allows_is_refused_whoever_made_the_verifier
    transmitter = TestTransmitter.new
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    hour_old = transmitter.sign_set(claims.merge("iat" => Time.now.to_i - 3600, "jti" => "old"))
    fresh = transmitter.sign_set(claims)

    # any age by default
    any_age = receiver(push_config(transmitter), http_client: transmitter.client)

    assert_equal 202, any_age.push_handler.handle(SECRET, hour_old).status

    config = push_config(transmitter)
    config.set_validation.event_max_age = { "caep" => 30 * 60 }
    limited = receiver(config, http_client: transmitter.client)

    assert_equal 400, limited.push_handler.handle(SECRET, hour_old).status
    assert_equal 202, limited.push_handler.handle(SECRET, fresh).status
    verifier = limited.transmitters[0].verifier

    assert_kind_of JwtVerifier, verifier
    assert_equal 1, verifier.policies.length, "the policy was added a second time"

    # a verifier a customizer made of other options has no age limit: it is given the one of the
    # configuration, and the policy of the application
    asked = []
    application = ->(token) { asked << token.jti }
    replace_verifier = lambda do |built|
      built.verifier = JwtVerifier.new(built.issuer, built.keys, EasySsf.default_verifier_options.with(policies: []))
    end
    replaced = receiver(config, http_client: transmitter.client, transmitter_customizers: [replace_verifier],
                                policies: [application])

    assert_equal 400, replaced.push_handler.handle(SECRET, hour_old).status
    assert_empty asked, "asked about a SET the configuration refuses"
    assert_equal 202, replaced.push_handler.handle(SECRET, fresh).status
    assert_equal [claims["jti"]], asked

    # a verifier of another kind gets the policies around it
    wrap = ->(built) { built.verifier = Wrapping.new(JwtVerifier.new(built.issuer, built.keys)) }
    wrapped = receiver(config, http_client: transmitter.client, transmitter_customizers: [wrap])

    assert_equal 400, wrapped.push_handler.handle(SECRET, hour_old).status
  end

  def test_family_of_the_configuration_is_registered_and_named_where_a_setting_names_one
    transmitter = TestTransmitter.new
    namespace = "https://events.configured.example/"
    config = push_config(transmitter)
    config.event_families = { "configured" => namespace }
    config.event_aliases = { "ConfiguredThing" => "#{namespace}thing" }
    config.set_validation.event_max_age = { "CONFIGURED" => 30 * 60 }
    built = receiver(config, http_client: transmitter.client)
    family = EventFamily.named("configured")

    refute_nil family
    assert_equal namespace, family.namespace
    claims = transmitter.set_claims_with_payload("ConfiguredThing", alice(transmitter), {})
    hour_old = transmitter.sign_set(claims.merge("iat" => Time.now.to_i - 3600))

    assert_equal 400, built.push_handler.handle(SECRET, hour_old).status
    assert_equal 202, built.push_handler.handle(SECRET, transmitter.sign_set(claims.merge("jti" => "fresh"))).status
  end

  def test_family_or_alias_that_is_refused_fails_the_start_and_registers_nothing
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_families = { "refused-one" => EventFamily::CAEP.namespace, "refused-two" => "no-namespace" }
    config.event_aliases = { "caep" => "https://events.refused.example/x", "Refused-One" => "urn:refused:one" }
    refused = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }

    assert_equal %w[
      easyssf.receiver.event-families.refused-one easyssf.receiver.event-families.refused-two
      easyssf.receiver.event-aliases.caep easyssf.receiver.event-aliases.Refused-One
    ], refused.failures.map { |failure| failure.split(":").first }, refused.failures.inspect
    assert_nil EventFamily.named("refused-two")
    refute EventTypes.alias?("Refused-One")
  end

  def test_family_without_event_types_cannot_be_asked_for_and_a_refused_event_type_fails_the_start
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_families = {
      "asked-empty" => "urn:asked:empty:",
      "asked-broken" => EventFamilySettings.new(namespace: "urn:asked:broken:", event_types: ["fine", "bro%zzken"])
    }
    config.stream.events_requested = %w[asked-empty ASKED-BROKEN caep]
    failures = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }.failures

    requested = failures.select { |failure| failure.start_with?("easyssf.receiver.stream.events-requested") }

    assert_equal 1, requested.length, failures.inspect
    assert_includes requested.first, "asked-empty"
    assert_equal(1, failures.count { |failure| failure.start_with?("easyssf.receiver.event-families.asked-broken") })
    assert_equal 2, failures.length, failures.inspect
    assert_nil EventFamily.named("asked-empty")
    refute EventTypes.alias?("AskedBrokenFine")
  end

  def test_family_mapping_of_the_configuration_with_what_is_no_setting_is_reported
    config = ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => "https://idp.example",
        "expected-audience" => "app",
        "event-families" => {
          "bound-a" => { "namespace" => "urn:bound:a:", "event-typs" => ["x"] },
          "bound-b" => { "event-types" => ["x"] },
          "bound-c" => { "namespace" => "urn:bound:c:", "event-types" => "x" },
          "bound-d" => 7
        }
      }
    )
    refused = assert_raises(ConfigurationError) { config.validate }

    assert_equal %w[
      easyssf.receiver.event-families.bound-a.event-typs easyssf.receiver.event-families.bound-b.namespace
      easyssf.receiver.event-families.bound-c.event-types easyssf.receiver.event-families.bound-d
    ], refused.failures.map { |failure| failure.split(":").first }, refused.failures.inspect
  end

  def test_family_of_the_configuration_names_its_event_types_and_stands_for_them_in_what_is_requested
    transmitter = TestTransmitter.new
    namespace = "https://events.fleet-config.example/v1/"
    config = ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => transmitter.issuer, "transmitter-access-token" => ACCESS_TOKEN,
        "delivery-method" => "poll",
        "event-families" => {
          "fleet-config" => { "namespace" => namespace, "event_types" => %w[vehicle-parked vehicle-moved] },
          "fleet-plain" => "urn:fleet:plain:"
        },
        "event-aliases" => { "FleetPlainThing" => "urn:fleet:plain:thing" },
        "event-actions" => { "FleetConfigVehicleParked" => "log" },
        "set-validation" => { "event-max-age" => { "fleetconfigvehiclemoved" => "1h" } },
        "stream" => { "management" => "receiver",
                      "events-requested" => %w[Fleet-Config fleet-plain CaepSessionRevoked] }
      }
    )

    assert_equal EventFamilySettings.new(namespace: namespace, event_types: %w[vehicle-parked vehicle-moved]),
                 config.event_families["fleet-config"]
    assert_equal config, ReceiverConfig.from_hash(config.to_h)
    built = receiver(config, http_client: transmitter.client)

    assert_equal "#{namespace}vehicle-parked", EventTypes.resolve("FleetConfigVehicleParked")
    registrar = built.transmitters[0].registrar
    built.start
    eventually(what: "the stream") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }
    built.stop

    assert_equal ["#{namespace}vehicle-moved", "#{namespace}vehicle-parked", "urn:fleet:plain:thing",
                  EventTypes::CAEP_SESSION_REVOKED], transmitter.streams[0]["events_requested"]
  end

  def test_limit_for_a_name_that_is_no_event_type_fails_the_start
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_aliases = { "AcmeLogin" => "https://events.acme.example/login-limits" }
    config.set_validation.event_max_age = {
      "CaepSesionRevoked" => 300, "acmelogin" => 300, "https://events.acme.example/" => 3600,
      "urn:acme:events:" => 3600, "risc" => 0,
      # ends like a namespace and is the start of no URI
      "foo/" => 300
    }
    refused = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }
    failures = refused.failures.join("\n")

    assert_includes failures, "set-validation.event-max-age.CaepSesionRevoked: is no event type"
    assert_includes failures, "set-validation.event-max-age.risc: must be positive"
    assert_includes failures, "set-validation.event-max-age.foo/: is no event type"
    refute_includes failures, "acmelogin", "an alias of the configuration is an event type"
    assert_equal 3, refused.failures.length
  end

  # easyssf.receiver.event-actions

  # A session terminator that can take the login out of a session as well.
  class EndingSessions
    include EasySsf::SessionTerminator
    include EasySsf::SessionReauthenticator

    attr_accessor :terminated
    attr_reader :asked

    def initialize
      @terminated = []
      @asked = []
    end

    def terminate_sessions(subject, _issuers)
      @terminated << subject
      1
    end

    def require_authentication(subject, _issuers)
      @asked << subject
      1
    end
  end

  # An action of the application.
  class Recorded
    include EasySsf::EventAction

    attr_reader :name, :applied

    def initialize(name)
      @name = name
      @applied = []
    end

    def apply(event, _context)
      @applied << event.alias_name
    end
  end

  def push(receiver, transmitter, event_type)
    subject = Subjects.complex_subject(user: alice(transmitter), session: Subjects.opaque("s1"))

    assert_equal 202, receiver.push_handler.handle(SECRET, transmitter.set(event_type, subject)).status
  end

  def test_events_do_what_the_configuration_maps_them_to
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    # as an environment variable has the key, which takes the default away
    config.event_actions = {
      "caepsessionrevoked" => "ignore", "CaepAssuranceLevelChange" => "require-authentication",
      "RiscAccountDisabled" => "LOGOUT_USER", "CaepDeviceComplianceChange" => "quarantine"
    }
    sessions = EndingSessions.new
    quarantine = Recorded.new("quarantine")
    built = receiver(config, http_client: transmitter.client, session_terminator: sessions,
                             event_actions: [quarantine])
    push(built, transmitter, "CaepSessionRevoked")

    assert_empty sessions.terminated, "ignored"
    push(built, transmitter, "CaepAssuranceLevelChange")

    assert_equal 1, sessions.asked.length
    assert_empty sessions.terminated, "the login is taken out, the session stays"
    push(built, transmitter, "RiscAccountDisabled")

    assert_equal ["s1", nil], sessions.terminated.map(&:session_id), "the session, then the sessions of the user"
    # the default that nothing was said of
    sessions.terminated = []
    push(built, transmitter, "CaepCredentialChange")

    assert_equal 2, sessions.terminated.length
    push(built, transmitter, "CaepDeviceComplianceChange")

    assert_equal ["CaepDeviceComplianceChange"], quarantine.applied
  end

  def test_action_of_the_application_replaces_the_one_of_the_receiver_of_that_name
    transmitter = TestTransmitter.new
    sessions = EndingSessions.new
    own = Recorded.new("terminate-session")
    built = receiver(push_config(transmitter), http_client: transmitter.client, session_terminator: sessions,
                                               event_actions: [own])
    push(built, transmitter, "CaepSessionRevoked")

    assert_equal ["CaepSessionRevoked"], own.applied
    assert_empty sessions.terminated
  end

  def test_deprecated_lists_replace_the_events_mapped_to_their_action
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.session_termination.user_event_types = ["RiscAccountDisabled"]
    config.session_termination.session_event_types = %w[CaepSessionEstablished RiscAccountDisabled]

    assert_equal(
      { EventTypes.resolve("RiscAccountDisabled") => "logout-user", # of both lists: it keeps logging the user out
        EventTypes.resolve("CaepSessionEstablished") => "terminate-session" },
      config.resolved_event_actions
    )
    sessions = EndingSessions.new
    built = receiver(config, http_client: transmitter.client, session_terminator: sessions)
    push(built, transmitter, "CaepSessionRevoked")
    push(built, transmitter, "CaepCredentialChange")

    assert_empty sessions.terminated, "the lists replace the defaults"
    push(built, transmitter, "CaepSessionEstablished")

    assert_equal ["s1"], sessions.terminated.map(&:session_id)
  end

  def test_event_action_for_something_that_is_no_event_type_or_no_action_fails_the_start
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_aliases = { "AcmeLogin" => "https://events.acme.example/login-limits" }
    config.event_actions = { "CaepSessionRevokd" => "ignore", "acmelogin" => "log" }
    refused = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }

    assert_equal [
      "easyssf.receiver.event-actions.CaepSessionRevokd: is no event type: neither the URI of one nor an alias"
    ], refused.failures
    config.event_actions = { "CaepSessionRevoked" => "lock-account" }
    refused = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }

    assert_includes refused.message, "There is no action 'lock-account'"
    assert_includes refused.failures[0], "log, logout-user, require-authentication, terminate-session"
  end

  def test_action_for_sessions_is_not_applied_where_there_are_none_and_a_warning_says_so
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_actions = { "RiscAccountDisabled" => "logout-user", "CaepRiskLevelChange" => "log" }
    log = StringIO.new
    built = Receiver.new(config, http_client: transmitter.client, logger: Logger.new(log))
    warnings = log.string.lines.select { |line| line.include?("WARN") }

    assert_equal 1, warnings.count { |line| line.include?("event-actions maps") }, "not for the defaults"
    assert_includes warnings.join, "RiscAccountDisabled to 'logout-user'"
    # log applies in any application
    push(built, transmitter, "CaepRiskLevelChange")

    assert_includes log.string, "logged by the action 'log'"
  end

  def test_session_terminator_is_called_for_session_events
    transmitter = TestTransmitter.new
    terminated = []
    within = []
    terminate = lambda do |subject, issuers|
      terminated << subject
      within << issuers
      1
    end
    receiver = receiver(push_config(transmitter), http_client: transmitter.client, session_terminator: terminate)
    encoded_set = transmitter.set("CaepSessionRevoked",
                                  Subjects.complex_subject(user: alice(transmitter), session: Subjects.opaque("s1")))

    assert_equal 202, receiver.push_handler.handle(SECRET, encoded_set).status
    assert_equal ["s1"], terminated.map(&:session_id), "terminated"
    assert_equal [transmitter.issuer], within[0], "within the issuer of the transmitter"
  end

  def test_user_agent_is_sent_when_configured
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.http.user_agent = "my-app/1.0"
    client = transmitter.client
    receiver = receiver(config, http_client: client)

    assert_equal 202,
                 receiver.push_handler.handle(SECRET, transmitter.set("CaepSessionRevoked", alice(transmitter))).status
    assert_equal "my-app/1.0", transmitter.last_user_agent
    assert_equal 2, transmitter.requests, "metadata and JWK Set, through the application's client"
    # the application's client is not changed
    assert_match(/\AFaraday/, client.headers["User-Agent"])
    refute_same client, receiver.http_client
  end

  # not in the Python suite, where httpx sends a request through a client as it is: what the
  # connection that adds the user agent hands on to the one of the application
  def test_user_agent_connection_sends_the_request_through_the_application_s_connection_as_it_is
    seen = []
    client = EasySsf::Testing.client_for do |request|
      seen << request
      EasySsf::Testing::Response.json(200, { "ok" => true })
    end
    client.headers["X-App"] = "mine"
    through = Internal.with_user_agent(client, "my-app/1.0")
    response = EasySsf.exchange(through, "POST", "https://transmitter.example/streams?b=2&a=1%20x",
                                json_body: '{"a":1}', endpoint: Endpoint::CONFIGURATION, context: { marker: 1 },
                                authorizer: FixedToken.new("t0k3n"))

    assert_equal [200, '{"ok":true}'], [response.status, response.body]
    request = seen.fetch(0)

    assert_equal "POST", request.http_method
    assert_equal "https://transmitter.example/streams?b=2&a=1%20x", request.url.to_s, "the query as written"
    assert_equal '{"a":1}', request.body
    assert_equal(["my-app/1.0", "mine", "Bearer t0k3n", "application/json"],
                 %w[User-Agent X-App Authorization Content-Type].map { |name| request.header(name) })
    assert_equal 1, request.context[:marker], "the context of the request"
    assert_equal Endpoint::CONFIGURATION, request.context[ENDPOINT_EXTENSION]
    refute_nil request.timeout, "the timeout of the call"
    # a failure of the application's connection is the failure of the call
    failing = EasySsf::Testing.client_for { |_request| raise Faraday::ConnectionFailed, "refused" }

    assert_raises(Faraday::ConnectionFailed) do
      EasySsf.send_request(Internal.with_user_agent(failing, "my-app/1.0"), "GET", "https://transmitter.example/x")
    end
  end

  def test_max_response_size_bounds_every_call_to_the_transmitter
    transmitter = TestTransmitter.new
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.delivery_method = "poll"
    config.oauth2 = OAuth2Config.new(token_uri: transmitter.token_url, client_id: CLIENT_ID,
                                     client_secret: CLIENT_SECRET)
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.http.max_response_size = 100
    receiver = receiver(config, http_client: transmitter.client)
    built = receiver.transmitters[0]

    assert_equal 100, built.metadata.max_response_size
    assert_equal 100, built.stream_client.max_response_size
    assert_instance_of ClientCredentialsTokenProvider, built.tokens
    assert_equal 100, built.tokens.options.max_response_size
    assert_equal 100, built.poller.options.max_response_size
    # the metadata of the test transmitter is larger than 100 bytes
    error = assert_raises(TransmitterUnavailableError) { built.metadata.resolve }

    assert_match(/larger than the 100 bytes accepted/, error.message)
    assert_equal built.metadata.metadata_urls.size, transmitter.requests, "each location once, not tried again"
  end

  def test_receiver_registers_the_aliases_only_after_the_whole_configuration_passed
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.event_aliases = { "AcmeLoginRcv" => "https://events.acme.example/login-rcv" }
    config.push.endpoint_path = "no-slash"
    error = assert_raises(ConfigurationError) { receiver(config, http_client: transmitter.client) }

    assert_match(/push\.endpoint-path/, error.message)
    refute EventTypes.alias?("AcmeLoginRcv"), "a failed validation registered the alias"
    config.push.endpoint_path = "/ssf/push"
    receiver(config, http_client: transmitter.client)

    assert_equal "https://events.acme.example/login-rcv", EventTypes.resolve("AcmeLoginRcv"),
                 "the receiver registers the aliases"
  end

  def test_disabled_receiver_is_refused
    config = EasySsf.default_receiver_config
    config.enabled = false

    assert_raises(ReceiverDisabledError) { Receiver.new(config) }
    assert_raises(ConfigurationError) { Receiver.new(EasySsf.default_receiver_config) }
  end

  def test_receiver_starts_again_after_the_context_of_start_was_cancelled
    # there is no context to cancel with threads: stop ends the work of start, and start works again
    transmitter = TestTransmitter.new
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = transmitter.issuer
    config.transmitter_access_token = ACCESS_TOKEN
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    config.push.expected_auth_header = SECRET
    receiver = receiver(config, http_client: transmitter.client)
    registrar = receiver.transmitters[0].registrar

    refute_nil registrar
    receiver.start
    receiver.start # a second start while started does nothing
    eventually(what: "the stream") { registrar.state.equal?(StreamRegistrarState::REGISTERED) }
    receiver.stop

    refute_predicate registrar, :running?, "stop waits for the registrar to end"
    transmitter.set_available(false)
    receiver.start

    assert_predicate registrar, :running?, "not started again"
    receiver.stop

    refute_predicate registrar, :running?, "not stopped"
  end

  def test_receiver_without_a_given_client_makes_its_own_and_closes_it
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter))

    assert_instance_of Faraday::Connection, receiver.http_client
    assert_same receiver.transmitters[0], receiver.transmitter("default")
    assert_nil receiver.transmitter("other")
    assert_same receiver.transmitters[0], receiver.transmitter_by_issuer(transmitter.issuer)
    assert_equal "default", receiver.name_of(transmitter.issuer)
    assert_equal "https://unknown.example", receiver.name_of("https://unknown.example")
    assert_includes receiver.inspect, "default"
    refute_predicate receiver, :closed?
    closes = count_closes(receiver.http_client)
    receiver.run do
      assert_predicate receiver, :started?
      assert_empty closes
    end

    assert_predicate receiver, :closed?
    refute_predicate receiver, :started?
    assert_equal 1, closes.size, "the receiver's own client is closed with it"
    receiver.close # a second close has no effect

    assert_equal 1, closes.size
    error = assert_raises(ReceiverClosedError) { receiver.start }

    assert_match(/closed/, error.message)
  end

  def test_receiver_leaves_a_given_client_open_and_closes_the_user_agent_wrapper
    transmitter = TestTransmitter.new
    given = count_closes(transmitter.client)
    config = push_config(transmitter)
    config.http.user_agent = "app/1"
    receiver = receiver(config, http_client: transmitter.client)

    refute_same transmitter.client, receiver.http_client, "the client of the receiver's own adds the user agent"
    wrapper = count_closes(receiver.http_client)
    receiver.run { nil }

    assert_equal 1, wrapper.size, "the wrapper is the receiver's to close"
    assert_empty given, "the given client is the caller's"
    plain = receiver(push_config(transmitter), http_client: transmitter.client)
    plain.close

    assert_empty given
  end

  def test_stop_leaves_the_clients_open_for_a_later_start
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter))
    closes = count_closes(receiver.http_client)
    receiver.start
    receiver.stop

    assert_empty closes
    refute_predicate receiver, :closed?
    receiver.start
    receiver.close

    assert_equal 1, closes.size
  end

  # The Python test builds the receiver without a client and asks whether the one it made was
  # closed. Its pollers call the transmitters meanwhile, so the receiver here gets the in-process
  # client and a user agent: the connection that adds it is the receiver's own to close.
  def test_stop_stops_every_transmitter_although_one_fails_and_aclose_closes_the_client_regardless
    transmitters = three_transmitters
    config = polling_config(*transmitters)
    config.http.user_agent = "app/1"
    receiver = receiver(config, http_client: EasySsf::Testing.client_for(*transmitters))
    closes = count_closes(receiver.http_client)
    pollers = receiver.transmitters.map(&:poller)
    failing = receiver.transmitter("b")

    refute_nil failing
    original_stop = failing.poller.method(:stop)
    failing.poller.define_singleton_method(:stop) do
      original_stop.call
      raise IOError, "flush failed"
    end
    receiver.start
    error = assert_raises(IOError) { receiver.close }

    assert_match(/flush failed/, error.message)
    refute_predicate receiver, :started?
    assert_predicate receiver, :closed?
    assert pollers.none?(&:running?), "the transmitters after the failing one were stopped too"
    assert_equal 1, closes.size, "the client is closed although stop failed"
  end

  def test_aclose_closes_every_owned_client_although_one_fails
    transmitter = TestTransmitter.new
    config = push_config(transmitter)
    config.http.user_agent = "app/1" # two owned clients: the receiver's own and the wrapper
    receiver = receiver(config)
    wrapper = receiver.http_client
    own = receiver.instance_variable_get(:@owned_clients)[0]

    refute_same own, wrapper
    closes = count_closes(own)
    wrapper.define_singleton_method(:close) { raise IOError, "close failed" }
    error = assert_raises(IOError) { receiver.close }

    assert_match(/close failed/, error.message)
    assert_predicate receiver, :closed?
    assert_equal 1, closes.size, "the client behind the failing one was closed too"
  end

  def test_failed_start_stops_the_transmitters_started_before_and_leaves_the_receiver_stopped
    transmitters = three_transmitters
    receiver = receiver(polling_config(*transmitters), http_client: EasySsf::Testing.client_for(*transmitters))
    pollers = receiver.transmitters.map(&:poller)

    assert pollers.none?(&:nil?)
    failing = receiver.transmitter("b")

    refute_nil failing
    failing.poller.define_singleton_method(:start) { raise IOError, "no socket" }
    error = assert_raises(IOError) { receiver.start }

    assert_match(/no socket/, error.message)
    refute_predicate receiver, :started?
    refute_predicate pollers[0], :running?, "the poller started before the failure was stopped again"
    refute_predicate pollers[2], :running?, "the poller after the failure was never started"
    failing.poller.singleton_class.send(:remove_method, :start)
    receiver.start # start works again after the rollback

    assert_predicate receiver, :started?
    assert pollers.all?(&:running?)
    receiver.close

    assert pollers.none?(&:running?)
  end

  # -- not in the Python suite: the Ruby shapes of the lifecycle --------------------------------------

  def test_stop_and_close_do_nothing_without_a_start_and_when_called_again
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), http_client: transmitter.client)

    assert_nil receiver.stop
    assert_nil receiver.stop
    assert_same receiver, receiver.start
    assert_nil receiver.stop
    assert_nil receiver.stop
    refute_predicate receiver, :started?
    assert_nil receiver.close
    assert_nil receiver.close
    assert_predicate receiver, :closed?
  end

  def test_run_closes_the_receiver_when_the_block_raises_and_returns_what_the_block_returns
    transmitter = TestTransmitter.new
    receiver = receiver(push_config(transmitter), http_client: transmitter.client)

    assert_raises(ArgumentError) { receiver.run }
    assert_raises(IOError) { receiver.run { raise IOError, "the application failed" } }
    assert_predicate receiver, :closed?
    receiver = receiver(push_config(transmitter), http_client: transmitter.client)

    assert_equal(:done, receiver.run { |given| given.equal?(receiver) && given.started? ? :done : :not })
  end

  def test_open_builds_starts_and_closes_a_receiver_around_the_block
    transmitter = TestTransmitter.new
    opened = nil
    result = Receiver.open(push_config(transmitter), http_client: transmitter.client,
                                                     logger: Logger.new(File::NULL)) do |receiver|
      opened = receiver

      assert_predicate receiver, :started?
      receiver.transmitters.size
    end

    assert_equal 1, result
    assert_predicate opened, :closed?
    assert_raises(ArgumentError) { Receiver.open(push_config(transmitter), http_client: transmitter.client) }
  end

  def test_start_and_stop_from_several_threads_leave_the_receiver_stopped
    transmitters = three_transmitters
    receiver = receiver(polling_config(*transmitters), http_client: EasySsf::Testing.client_for(*transmitters))
    pollers = receiver.transmitters.map(&:poller)
    threads = Array.new(8) do |index|
      Thread.new { 5.times { index.even? ? receiver.start : receiver.stop } }
    end
    threads.each(&:join)
    receiver.stop

    refute_predicate receiver, :started?
    assert pollers.none?(&:running?), "a start that raced a stop left a poller running"
  end

  # PerTransmitterPushEndpointIntegrationTests of the Spring Boot starter

  # A receiver with two transmitters that push and one that is polled.
  def pushing(endpoints)
    first = TestTransmitter.new(host: "first.example")
    second = TestTransmitter.new(host: "second.example")
    polled = TestTransmitter.new(host: "polled.example")
    config = EasySsf.default_receiver_config
    config.transmitter_issuer = first.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = "Bearer first"
    config.push.endpoints = endpoints
    other = TransmitterConfig.new(transmitter_issuer: second.issuer, expected_audience: AUDIENCE)
    other.push.expected_auth_header = "Bearer second"
    poll = TransmitterConfig.new(transmitter_issuer: polled.issuer, expected_audience: AUDIENCE,
                                 delivery_method: "poll")
    poll.poll.endpoint_url = polled.poll_url
    poll.poll.auto_startup = false
    config.transmitters = { "second" => other, "polled" => poll }
    [first, second, receiver(config, http_client: EasySsf::Testing.client_for(first, second, polled))]
  end

  def a_set_of(transmitter)
    transmitter.set("CaepSessionRevoked", alice(transmitter))
  end

  # The status and the body the push endpoints of the receiver answer a POST with.
  def post(receiver, path, authorization, body)
    env = { "REQUEST_METHOD" => "POST", "SCRIPT_NAME" => "", "PATH_INFO" => path, "HTTP_AUTHORIZATION" => authorization,
            "rack.input" => StringIO.new(body) }
    status, _, content = EasySsf::Rack.push_endpoints_app(receiver.push_endpoints).call(env)
    [status, content.join]
  end

  def test_serves_an_endpoint_per_transmitter_next_to_the_shared_one
    first, second, receiver = pushing("both")

    assert_equal ["/ssf/push", "/ssf/push/default", "/ssf/push/second"], receiver.push_endpoints.keys
    # the shared endpoint tells the transmitters apart by the issuer of the SET
    assert_equal 202, post(receiver, "/ssf/push", "Bearer first", a_set_of(first)).first
    assert_equal 202, post(receiver, "/ssf/push", "Bearer second", a_set_of(second)).first
    # the endpoint of a transmitter
    assert_equal 202, post(receiver, "/ssf/push/default", "Bearer first", a_set_of(first)).first
    assert_equal 202, post(receiver, "/ssf/push/second", "Bearer second", a_set_of(second)).first
    # the header of the transmitter of the endpoint, checked before the body is read
    endpoint = receiver.push_endpoints["/ssf/push/second"]

    assert_equal 401, endpoint.authenticate("Bearer first")&.status
    assert_nil receiver.push_handler.authenticate("Bearer first"), "the shared endpoint cannot tell yet"
    # a valid SET of another transmitter of the receiver
    status, body = post(receiver, "/ssf/push/second", "Bearer second", a_set_of(first))

    assert_equal 400, status
    assert_equal "invalid_issuer", JSON.parse(body)["err"]
    # no transmitter of that name, one that is polled, and paths below
    ["/ssf/push/unknown", "/ssf/push/polled", "/ssf/push/", "/ssf/push/second/more", "/ssf/pushy",
     "/other"].each do |path|
      assert_equal 404, post(receiver, path, "Bearer second", a_set_of(second)).first, path
    end
    refute_nil receiver.push_handler_for("second")
    assert_nil receiver.push_handler_for("polled"), "a handler per transmitter that pushes"
    assert_nil receiver.push_handler_for("unknown")
  end

  def test_serves_the_endpoints_the_configuration_asks_for
    first, _, shared = pushing("")

    assert_equal ["/ssf/push"], shared.push_endpoints.keys, "shared, the default: the endpoint for all transmitters"
    assert_equal 202, post(shared, "/ssf/push", "Bearer first", a_set_of(first)).first
    assert_equal 404, post(shared, "/ssf/push/default", "Bearer first", a_set_of(first)).first
    _, _, per_transmitter = pushing("per-transmitter")

    assert_equal ["/ssf/push/default", "/ssf/push/second"], per_transmitter.push_endpoints.keys, "no shared endpoint"
    assert_equal 404, post(per_transmitter, "/ssf/push", "Bearer first", a_set_of(first)).first
    assert_equal 202, post(per_transmitter, "/ssf/push/default", "Bearer first", a_set_of(first)).first
    config = push_config(first)
    config.push.endpoints = "each"
    failed = assert_raises(ConfigurationError) { receiver(config, http_client: first.client) }

    assert_match(/push\.endpoints/, failed.message)
    # a single transmitter has its endpoint as well
    config.push.endpoints = "PER_TRANSMITTER"
    single = receiver(config, http_client: first.client)

    assert_equal 202, post(single, "/ssf/push/default", SECRET, a_set_of(first)).first
    assert_equal 401, post(single, "/ssf/push/default", "Bearer wrong", a_set_of(first)).first
  end

  def test_rejected_set_of_a_made_up_issuer_counts_for_no_transmitter
    transmitter = TestTransmitter.new
    counted = []
    counting = Class.new(NoopMetrics) do
      define_method(:set_received) { |issuer, _delivery, _outcome| counted << issuer }
    end
    receiver = receiver(push_config(transmitter), http_client: transmitter.client, metrics: counting.new)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://another-receiver.example"

    assert_equal 400, receiver.push_handler.handle(SECRET, transmitter.sign_set(claims)).status
    claims["iss"] = "https://made-up.example"

    assert_equal 400, receiver.push_handler.handle(SECRET, transmitter.sign_set(claims)).status
    # no transmitter is nil here, "" in the Python port
    assert_equal [transmitter.issuer, nil], counted
  end
end
