# frozen_string_literal: true

require "test_helper"

# Runs the application against the in-process +TestTransmitter+, without the demo, and plays the
# life of a user: the port of +ExampleScimProvisioningApplicationTests+ of the Java example and
# of +main_test.go+ of the Go example. The receiver polls, so the tests queue a SET at the
# transmitter and wait for what the handler makes of it.
class ApplicationTest < Minitest::Test
  include Rack::Test::Methods
  include ScimProvisioningTesting

  Config = ScimProvisioning::Config
  User = ScimProvisioning::User
  EventTypes = EasySsf::EventTypes
  ALICE = "/Users/2b2f880af6674ac284bae9381673d462"
  ALICE_ID = "2b2f880af6674ac284bae9381673d462"

  attr_reader :app

  def setup
    @transmitter = EasySsf::Testing::TestTransmitter.new
    @application = start(@transmitter, demo: false)
    @app = @application.rack
    @directory = @application.directory
  end

  def eventually(what, &)
    EasySsf::Testing.eventually(what: what, &)
  end

  # A signed SET with the event about the resource, addressed to the audience the transmitter
  # assigned to the stream of the receiver.
  def set_for(event_type, payload = nil, uri: ALICE, external_id: "alice")
    subject = EasySsf::Subjects.scim(uri, external_id: external_id)
    claims = @transmitter.set_claims_with_payload(event_type, subject, payload)
    claims["aud"] = @transmitter.streams.first["aud"]
    [claims["jti"], @transmitter.sign_set(claims)]
  end

  # Queues the SET for the next poll of the receiver, as the transmitter would; returns its jti.
  def transmit(event_type, payload = nil, **)
    jti, set = set_for(event_type, payload, **)
    @transmitter.queue_set(set)
    jti
  end

  def test_registers_a_poll_stream_for_the_scim_events
    stream = @transmitter.streams.first

    assert_equal EasySsf::POLL_URI, stream.dig("delivery", "method")
    assert_equal Config::EVENTS_REQUESTED.map { |name| EventTypes.resolve(name) }, stream["events_requested"]
    assert_equal "example-scim-provisioning", stream["description"]
    assert_equal 11, stream["events_requested"].size
  end

  def test_rejects_a_set_for_another_audience
    claims = @transmitter.set_claims_with_payload(EventTypes::SCIM_PROV_CREATE_FULL, EasySsf::Subjects.scim(ALICE),
                                                  { "data" => { "userName" => "alice" } })
    @transmitter.queue_set(@transmitter.sign_set(claims))
    eventually("the receiver reports the SET") { !@transmitter.reported_errors.empty? }

    assert_equal([[claims["jti"], "invalid_audience"]], @transmitter.reported_errors.map { |e| [e.jti, e.code] })
    assert_empty @directory.all
  end

  def test_mirrors_the_life_of_a_user
    transmit(EventTypes::SCIM_PROV_CREATE_FULL,
             { "version" => "1",
               "data" => { "userName" => "alice",
                           "name" => { "givenName" => "Alice", "familyName" => "Adams" },
                           "emails" => [{ "value" => "alice@example.com" }] } })
    eventually("alice is created") { @directory.find(ALICE_ID) }

    assert_equal User.new(id: ALICE_ID, external_id: "alice", user_name: "alice", display_name: "Alice Adams",
                          emails: ["alice@example.com"], active: true, version: "1"), @directory.find(ALICE_ID)
    get "/users"

    assert_equal 200, last_response.status
    assert_includes last_response.body, '"userName":"alice"'
    assert_includes last_response.body, '"displayName":"Alice Adams"'

    transmit(EventTypes::SCIM_PROV_PATCH_FULL,
             { "version" => "2",
               "data" => { "Operations" => [{ "op" => "replace", "path" => "displayName", "value" => "Alice Baker" },
                                            { "op" => "replace", "value" => { "active" => false } }] } })
    eventually("alice is patched") { @directory.find(ALICE_ID).version == "2" }
    alice = @directory.find(ALICE_ID)

    assert_equal ["Alice Baker", false], [alice.display_name, alice.active]

    transmit(EventTypes::SCIM_PROV_ACTIVATE)
    eventually("alice is activated") { @directory.find(ALICE_ID).active }

    # a notice carries no data and changes nothing
    notice = transmit(EventTypes::SCIM_PROV_PUT_NOTICE, { "attributes" => ["userName"] })
    eventually("the notice is acknowledged") { @transmitter.acknowledged_sets.include?(notice) }

    assert_equal alice.with(active: true), @directory.find(ALICE_ID)

    transmit(EventTypes::SCIM_PROV_DELETE)
    eventually("alice is deleted") { @directory.find(ALICE_ID).nil? }
    get "/users/#{ALICE_ID}"

    assert_equal 404, last_response.status
    assert_empty @transmitter.reported_errors
  end

  def test_ignores_groups
    transmit(EventTypes::SCIM_PROV_CREATE_FULL, { "data" => { "displayName" => "crmUsers" } },
             uri: "/Groups/176f397ec4c44b94b2cfcb759780b8c2", external_id: "crmUsers")
    transmit(EventTypes::SCIM_PROV_CREATE_FULL, { "data" => { "userName" => "jdoe" } },
             uri: "/Users/44f6142df96bd6ab61e7521d9", external_id: nil)
    eventually("jdoe is created") { @directory.find("44f6142df96bd6ab61e7521d9") }

    assert_equal ["44f6142df96bd6ab61e7521d9"], @directory.all.map(&:id)
  end

  def test_a_set_delivered_again_is_not_applied_a_second_time
    jti, set = set_for(EventTypes::SCIM_PROV_CREATE_FULL, { "data" => { "userName" => "alice" } })
    @transmitter.queue_set(set)
    eventually("the SET is acknowledged") { @transmitter.acknowledged_sets == [jti] }

    refute_nil @directory.find(ALICE_ID)
    @directory.remove(ALICE_ID)
    @transmitter.queue_set(set)
    eventually("the duplicate is acknowledged") { @transmitter.acknowledged_sets == [jti, jti] }

    assert_nil @directory.find(ALICE_ID), "the duplicate was acknowledged and skipped"
  end

  def test_has_no_demo_provider_and_no_push_endpoint_without_the_demo
    get "/demo/scim/events"

    assert_equal 404, last_response.status
    post "/demo/scim/Users", "{}", "CONTENT_TYPE" => "application/json"

    assert_equal 404, last_response.status
    post "/ssf/push", "not.a.set", "CONTENT_TYPE" => "application/secevent+jwt"

    assert_equal 404, last_response.status, "the receiver polls, nothing is pushed to it"
  end

  def test_reports_the_health_of_the_receiver
    eventually("the receiver has polled") { @transmitter.poll_requests.positive? }
    eventually("the receiver is healthy") do
      get "/health"
      last_response.status == 200 && JSON.parse(last_response.body)["status"] == "healthy"
    end

    assert_includes last_response.body, @transmitter.streams.first["stream_id"]
  end

  def test_builds_the_user_from_the_scim_representation_and_applies_patches
    data = { "userName" => "carol", "name" => { "givenName" => "Carol", "familyName" => "Clark" },
             "emails" => [{ "type" => "work", "value" => "carol@example.com" }, "carol@home.example"] }
    user = User.from_scim("1", "carol", data, "1")

    assert_equal User.new(id: "1", external_id: "carol", user_name: "carol", display_name: "Carol Clark",
                          emails: %w[carol@example.com carol@home.example], active: true, version: "1"), user
    patched = user.patched("displayName", "Carol Davis").patched("active", "false").patched("phoneNumbers", ["+1"])

    assert_equal ["Carol Davis", false], [patched.display_name, patched.active]
    assert_equal user.with(display_name: "Carol Davis", active: false), patched
  end

  def test_listens_on_the_port_of_the_other_examples
    config = Config.new

    assert_equal ["localhost", 8083, true], [config.host, config.port, config.autoplay]
    all_interfaces = Config.new(listen: ":9000", autoplay: false)

    assert_equal ["0.0.0.0", 9000, false], [all_interfaces.host, all_interfaces.port, all_interfaces.autoplay]
    assert_raises(ArgumentError) { Config.new(listen: "localhost") }
  end

  def test_the_receiver_configuration_polls_a_stream_of_its_own_every_two_seconds
    config = Config.receiver_config(@transmitter)

    assert_empty config.validate
    assert_equal [@transmitter.issuer, "poll", 2, 1],
                 [config.transmitter_issuer, config.delivery_method.to_s, config.poll.interval,
                  config.poll.initial_delay]
    assert_equal %w[receiver example-scim-provisioning], [config.stream.management.to_s, config.stream.description]
  end
end
