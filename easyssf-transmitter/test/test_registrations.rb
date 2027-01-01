# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# What a transmitter knows of a receiver, verification after creation, and receivers that went
# quiet: +tests/test_registrations.py+ of the Python port, what must be refused first. Where
# pytest runs a test once per parameter, the test here goes through the parameters.
class TransmitterRegistrationsTest < Minitest::Test
  include TransmitterSupport

  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked")
  PUSH = { "method" => EasySsf::PUSH_URI, "endpoint_url" => PUSH_URL }.freeze

  def events_of(sets)
    sets.values.map { |encoded| token_of(encoded).events.keys.first }
  end

  def stream_events_of(sets)
    sets.values.map { |encoded| StreamEvent.in_token(token_of(encoded)).first }
  end

  def registration(name = "receiver", **)
    ReceiverRegistration.new(name: name, **)
  end

  # what is refused

  def test_pattern_is_a_url_with_at_most_one_star_at_its_end
    [
      "*",
      "https://*.example/push",
      "https://receiver.example*",
      "https://receiver.example/*/push",
      "receiver.example/push",
      "/push",
      "https://receiver.example",
      "https://user@receiver.example/push",
      "https://receiver.example/push#here",
      "https://receiver.example:port/push",
      "https://receiver.example/pu sh",
      # a prefix is the path an endpoint begins with, which has no query
      "https://receiver.example/push?tenant=*",
      "https://receiver.example/push?*",
      # a path no push endpoint may use fits nothing
      "https://receiver.example/ssf/.",
      "https://receiver.example/ssf/../*",
      "https://receiver.example/ssf/a%5Cb",
      "https://receiver.example/ssf/a%5cb*",
      ""
    ].each do |pattern|
      assert_raises(ArgumentError, pattern) { registration("acme", push_endpoint_patterns: [pattern]) }
      assert_raises(ArgumentError, pattern) { PushEndpointPolicy.validate_patterns([pattern]) }
      assert_raises(ArgumentError, pattern) { Settings.new(ISSUER, insecure_push_endpoint_urls: [pattern]) }
    end
  end

  def test_push_endpoint_that_fits_no_pattern_is_refused
    registered = registration(
      "acme", push_endpoint_patterns: ["https://receiver.example/ssf/*", "https://receiver.example/exact?tenant=1"]
    )

    [
      "https://receiver.example.evil.example/ssf/push", # another host that begins like it
      "https://evil.example/https://receiver.example/ssf/push",
      "https://receiver.example:8443/ssf/push", # another port
      "http://receiver.example/ssf/push", # another scheme
      "https://receiver.example/ssfx", # the prefix is /ssf/
      "https://receiver.example/other?next=/ssf/push",
      "https://user@receiver.example/ssf/push",
      "https://receiver.example/ssf/push#here",
      "https://receiver.example/ssf/../admin",
      "https://receiver.example/exact?tenant=2",
      "https://receiver.example/exactly",
      "https://receiver.example/EXACT?tenant=1",
      "receiver.example/ssf/push",
      "https://receiver.example:port/ssf/push"
    ].each do |endpoint|
      refute registered.may_be_pushed_to?(endpoint), endpoint
    end
  end

  def test_receiver_gets_only_the_events_and_delivery_methods_of_its_registration
    limited = registration(events: %w[CaepSessionRevoked RiscAccountDisabled], delivery_methods: [DeliveryMethod::POLL])
    fixture = new_fixture(registrations: [limited])
    refused = fixture.call("POST", "/streams", { "delivery" => PUSH })

    assert_equal 400, refused.status
    assert_includes JSON.parse(refused.body)["description"], "delivery.method"
    stream = fixture.create({ "events_requested" => %w[CaepSessionRevoked CaepCredentialChange] })

    # out of the ones the transmitter supports
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream["events_supported"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream["events_delivered"]
    assert_empty fixture.transmitter.publish(Caep::Event.of("CaepCredentialChange"), ALICE).queued
    # a receiver that is not registered gets what the transmitter offers to everybody
    other = fixture.create({ "delivery" => PUSH }, token: OTHER_TOKEN)

    assert_equal 2, other["events_supported"].length
  end

  def test_receiver_is_pushed_to_where_its_registration_says_only
    registered = registration(push_endpoint_patterns: ["https://app.example/ssf/*"])
    fixture = new_fixture(registrations: [registered])
    elsewhere = { "method" => PUSH_URI, "endpoint_url" => "https://elsewhere.example/ssf/push" }
    refused = fixture.call("POST", "/streams", { "delivery" => elsewhere })

    assert_equal 400, refused.status
    assert_includes JSON.parse(refused.body)["description"], "delivery.endpoint_url"
    # a path that fits the pattern and names another place fits none
    refute registered.may_be_pushed_to?("https://app.example/ssf/../admin")
    refute registered.may_be_pushed_to?("https://app.example/ssf/..%5cadmin")
    assert registered.may_be_pushed_to?("https://app.example/ssf/push.v2")
    stream_id = fixture.create({ "delivery" => PUSH })["stream_id"]
    # and again right before every push: the registration may have changed
    jti = fixture.transmitter.publish(SESSION_REVOKED, ALICE).queued[0][1]
    fixture.transmitter.registrations.save(ISSUER, registration(push_endpoint_patterns: ["https://moved.example/*"]))

    assert_equal 0, fixture.transmitter.drain
    assert_empty fixture.pusher.pushed
    entry = fixture.transmitter.outbox.find(ISSUER, stream_id, jti)

    assert_same EntryStatus::DEAD_LETTER, entry.status
    assert_includes entry.last_error, "not allowed"
  end

  def test_registration_says_the_most_a_receiver_may_do_whatever_its_credentials_allow
    fixture = new_fixture(registrations: [registration(access: ReceiverAccess::READ)])

    assert_equal 403, fixture.call("POST", "/streams", {}).status
    assert_empty fixture.json("GET", "/streams")
    # it does not give a receiver more than its credentials do
    fixture.transmitter.registrations.save(ISSUER, registration("reader", access: ReceiverAccess::MANAGE))

    assert_equal 403, fixture.call("POST", "/streams", {}, token: READ_TOKEN).status
  end

  def test_registration_is_of_one_transmitter_and_a_client_is_one_receiver
    store = InMemoryReceiverRegistrationStore.new
    store.save(ISSUER, registration("acme", client_id: "acme-client", events: ["CaepSessionRevoked"]))
    found = store.find_by_client_id("#{ISSUER}/", "acme-client")

    assert_equal "acme", found.name
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], found.events
    assert_nil store.find("https://idp.example/t2", "acme")
    assert_nil store.find_by_client_id("https://idp.example/t2", "acme-client")
    error = assert_raises(ArgumentError) { store.save(ISSUER, registration("other", client_id: "acme-client")) }

    assert_includes error.message, "acme-client"
    assert_raises(ArgumentError) { registration(" ") }
    assert_equal ["acme"], store.all(ISSUER).map(&:name)
    assert store.delete(ISSUER, "acme")
    refute store.delete(ISSUER, "acme")
  end

  # what a registration gives a receiver

  def test_registration_gives_a_receiver_an_audience_a_status_and_a_verification_interval_of_its_own
    registered = registration(audience: ["https://app.example"], default_stream_status: StreamState::PAUSED,
                              min_verification_interval: 0)
    fixture = new_fixture(registrations: [registered])
    stream = fixture.create({})
    stream_id = stream["stream_id"]

    assert_equal ["https://app.example"], stream["aud"]
    refute stream.key?("min_verification_interval"), "no limit for this receiver"
    # a new stream is looked at before it is delivered to: what is published meanwhile is kept
    assert_equal "paused", fixture.json("GET", "/status?stream_id=#{stream_id}")["status"]
    fixture.transmitter.publish(SESSION_REVOKED, ALICE)

    %w[one two].each do |state|
      assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => state }).status
    end

    assert_empty fixture.poll(stream_id)["sets"]
    fixture.transmitter.set_status(stream_id, StreamState::ENABLED)
    sets = fixture.poll(stream_id)["sets"]

    assert_equal 4, sets.length, "the event, the two verifications and the stream updated event"
    sets.each_value { |encoded| assert_equal ["https://app.example"], token_of(encoded).audience }
  end

  def test_verification_event_is_sent_whatever_the_status_where_the_registration_says_so
    # going by SSF 1.0, section 8.1.4, as Keycloak does; by default a verification follows the status
    fixture = new_fixture(registrations: [registration(verification_regardless_of_status: true)])
    stream_id = fixture.poll_stream
    %w[paused disabled].each do |status|
      fixture.json("POST", "/status", { "stream_id" => stream_id, "status" => status })
      fixture.clock.advance(120)

      assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id, "state" => status }).status
      sets = fixture.poll(stream_id)["sets"]
      verifications = stream_events_of(sets)

      assert_equal [status], verifications.map(&:state)
      fixture.poll(stream_id, { "maxEvents" => 0, "ack" => sets.keys })
    end
  end

  def test_stream_gets_a_verification_event_when_it_was_created_where_the_transmitter_says_so
    # nobody asked for it, so it has no state and does not count for the interval
    fixture = new_fixture(verify_stream_after_creation: true)
    polled = fixture.create({})["stream_id"]
    verifications = stream_events_of(fixture.poll(polled)["sets"])

    assert_equal 1, verifications.length
    assert_predicate verifications.first, :verification?
    refute verifications.first.payload.key?("state")
    assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => polled, "state" => "asked" }).status

    # a pushed stream gets it after a moment, so that it does not arrive before the answer
    pushed = fixture.create({ "delivery" => PUSH }, token: OTHER_TOKEN)["stream_id"]

    assert_equal 0, fixture.transmitter.drain
    assert_empty fixture.pusher.pushed
    # an event published within that time is pushed first
    first = fixture.transmitter.publish(SESSION_REVOKED, ALICE).queued
    fixture.transmitter.drain

    assert_equal(first.filter_map { |stream, jti| jti if stream == pushed },
                 fixture.pusher.pushed.map { |_, _, pushed_set| jti_of(pushed_set) })
    fixture.clock.advance(1.6)

    assert_equal 1, fixture.transmitter.drain
    assert_equal [EventTypes::SSF_STREAM_VERIFICATION], events_of({ "x" => fixture.pusher.pushed.last[2] })
  end

  def test_registration_decides_about_the_verification_after_creation_for_its_receiver
    fixture = new_fixture(verify_stream_after_creation: true,
                          registrations: [registration(verify_stream_after_creation: false)])

    assert_empty fixture.poll(fixture.create({})["stream_id"])["sets"]
    other = fixture.create({}, token: OTHER_TOKEN)["stream_id"]

    assert_equal 1, fixture.poll(other, token: OTHER_TOKEN)["sets"].length
  end

  # receivers that went quiet

  def test_stream_of_a_receiver_that_went_quiet_is_paused_disabled_or_deleted
    [%w[pause paused], %w[disable disabled], ["delete", nil]].each do |action, status|
      fixture = new_fixture(inactivity_timeout: 3600, inactivity_action: action)
      stream = fixture.create({})
      stream_id = stream["stream_id"]

      # SSF 1.0, section 8.1.1: the stream tells its receiver how long it may stay away
      assert_equal 3600, stream["inactivity_timeout"]
      fixture.clock.advance(50 * 60)

      assert_empty fixture.transmitter.expire_inactive_streams
      # activity is a request of the receiver for the stream: a poll, or a call to the API
      fixture.poll(stream_id)
      fixture.clock.advance(50 * 60)

      assert_empty fixture.transmitter.expire_inactive_streams
      fixture.clock.advance(11 * 60)

      assert_equal [stream_id], fixture.transmitter.expire_inactive_streams
      kept = fixture.transmitter.stream_store.find(ISSUER, stream_id)
      if status.nil?
        assert_nil kept
        next
      end

      assert_equal status, kept.status
      # the receiver is told with a stream updated event, and nothing happens a second time
      assert_empty fixture.transmitter.expire_inactive_streams
      assert_equal [EventTypes::SSF_STREAM_UPDATED], events_of(fixture.poll(stream_id)["sets"])
    end
  end

  def test_receiver_is_noted_as_seen_at_most_once_in_a_tenth_of_the_timeout
    fixture = new_fixture(inactivity_timeout: 3600)
    stream_id = fixture.create({})["stream_id"]
    created = fixture.transmitter.stream_store.find(ISSUER, stream_id)

    refute_nil created.last_activity_at
    fixture.clock.advance(5 * 60)
    fixture.poll(stream_id)
    seen = fixture.transmitter.stream_store.find(ISSUER, stream_id)

    assert_equal created.last_activity_at, seen.last_activity_at, "written again within six minutes"
    fixture.clock.advance(2 * 60)
    fixture.poll(stream_id)

    assert_equal fixture.clock.call, fixture.transmitter.stream_store.find(ISSUER, stream_id).last_activity_at
  end

  def test_registration_gives_a_receiver_a_timeout_of_its_own_and_nothing_expires_without_one
    fixture = new_fixture(inactivity_timeout: 3600, registrations: [registration(inactivity_timeout: 0)])
    stream = fixture.create({})

    refute stream.key?("inactivity_timeout")
    fixture.clock.advance(30 * 86_400)

    assert_empty fixture.transmitter.expire_inactive_streams
    # and one for a transmitter that has none for all receivers
    other = new_fixture(registrations: [registration(inactivity_timeout: 600)])
    stream_id = other.create({})["stream_id"]
    other.create({ "delivery" => { "method" => POLL_URI } }, token: OTHER_TOKEN)
    other.clock.advance(11 * 60)

    assert_equal [stream_id], other.transmitter.expire_inactive_streams
    error = assert_raises(ArgumentError) { Settings.new(ISSUER, inactivity_action: "ignore") }

    assert_includes error.message, "inactivity_action"
  end

  # what is allowed

  def test_push_endpoint_that_fits_a_pattern_is_allowed
    registered = registration(
      "acme",
      push_endpoint_patterns: ["https://receiver.example/ssf/*", "https://receiver.example/exact?tenant=1",
                               "https://receiver.example/.*", "http://*"]
    )

    [
      "https://receiver.example/ssf/push",
      "https://RECEIVER.example:443/ssf/push?tenant=7", # the query is whatever the receiver chose
      "https://receiver.example/ssf/",
      "https://receiver.example/exact?tenant=1",
      # a prefix that ends with a dot still stands for names such as .well-known
      "https://receiver.example/.well-known/push",
      "http://anywhere.example:8080/push"
    ].each do |endpoint|
      assert registered.may_be_pushed_to?(endpoint), "#{endpoint} fits a pattern"
    end
    # what a glob would take for wildcards is text
    literal = registration("acme", push_endpoint_patterns: ["https://receiver.example/p?sh", "https://[::1]/*"])

    refute literal.may_be_pushed_to?("https://receiver.example/push")
    assert literal.may_be_pushed_to?("https://[::1]/push")
    # no patterns: any URL the policy of the transmitter takes
    assert registration("acme").may_be_pushed_to?("https://anywhere.example/push")
  end

  def test_name_of_an_event_family_stands_for_its_event_types_in_what_a_transmitter_supports_and_a_receiver_gets
    settings = Settings.new(ISSUER, events_supported: %w[risc CaepSessionRevoked])

    assert_equal [*EventTypes.of_family(EventFamily::RISC), EventTypes::CAEP_SESSION_REVOKED],
                 settings.events_supported
    assert_equal EventTypes.of_family(EventFamily::CAEP), registration("acme", events: ["caep"]).events
    EventFamily.register("transmitter-empty", "urn:transmitter:empty:")
    error = assert_raises(ArgumentError) { Settings.new(ISSUER, events_supported: ["transmitter-empty"]) }

    assert_includes error.message, "transmitter-empty"
  end

  def test_name_of_an_event_family_is_no_event_type_a_receiver_asks_for
    stream = new_fixture.create({ "events_requested" => %w[caep CaepSessionRevoked] })

    assert_equal ["caep", EventTypes::CAEP_SESSION_REVOKED], stream["events_requested"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream["events_delivered"]
  end
end
