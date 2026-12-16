# frozen_string_literal: true

require "test_helper"

# The demo: the service provider API transmits SCIM Events that the receiver of the same
# application polls and mirrors, the walk-through of +example-scim-provisioning.http+. The port
# of +DemoScimProviderTests+ of the Java example and of the demo test of +main_test.go+.
class DemoProviderTest < Minitest::Test
  include Rack::Test::Methods
  include ScimProvisioningTesting

  DemoScimProvider = ScimProvisioning::DemoScimProvider

  attr_reader :app

  def setup
    @transmitter = EasySsf::Testing::TestTransmitter.new
  end

  # Starts the application with the demo and waits for the stream of its receiver.
  def start_demo
    @application = start(@transmitter, demo: true)
    @app = @application.rack
    @directory = @application.directory
  end

  def eventually(what, &)
    EasySsf::Testing.eventually(what: what, &)
  end

  def send_json(method, path, body)
    public_send(method, path, JSON.generate(body), "CONTENT_TYPE" => "application/json")
    last_response
  end

  def json
    JSON.parse(last_response.body)
  end

  def test_requests_to_the_demo_provider_are_mirrored_by_the_receiver
    start_demo
    created = send_json(:post, "/demo/scim/Users",
                        { "userName" => "carol", "externalId" => "carol",
                          "name" => { "givenName" => "Carol", "familyName" => "Clark" } })

    assert_equal 201, created.status, created.body
    claims = json["claims"]
    subject = claims["sub_id"]
    uri = subject["uri"]
    id = uri.delete_prefix("/Users/")

    assert_equal %w[scim carol], subject.values_at("format", "externalId")
    assert_equal %w[urn:ietf:params:scim:event:feed:add urn:ietf:params:scim:event:prov:create:full],
                 claims["events"].keys
    assert_equal @transmitter.streams.first["aud"], claims["aud"], "the audience the transmitter assigned to the stream"
    assert_equal "/demo/scim#{uri}", created.headers["location"]
    eventually("carol is mirrored") { @directory.find(id) }
    carol = @directory.find(id)

    assert_equal ["Carol Clark", "carol", "1"], [carol.display_name, carol.external_id, carol.version]

    notice = send_json(:patch, "/demo/scim/Users/#{id}?mode=notice",
                       { "Operations" => [{ "op" => "replace", "path" => "phoneNumbers", "value" => [] }] })

    assert_equal({ "version" => "2", "attributes" => ["phoneNumbers"] },
                 JSON.parse(notice.body).dig("claims", "events", "urn:ietf:params:scim:event:prov:patch:notice"))
    post "/demo/scim/Users/#{id}/deactivate"

    assert_equal 200, last_response.status
    eventually("carol is deactivated") { !@directory.find(id).active }

    assert_equal "1", @directory.find(id).version, "neither the notice nor the deactivation changed the version"

    delete "/demo/scim/Users/#{id}"
    eventually("carol is deleted") { @directory.find(id).nil? }
    get "/demo/scim/events"

    assert_equal 4, json.size
    assert(json.all? { |set| set["set"].count(".") == 2 })
    get "/users/#{id}"

    assert_equal 404, last_response.status
    eventually("every SET is acknowledged") { @transmitter.acknowledged_sets.size == 4 }

    assert_empty @transmitter.reported_errors
  end

  def test_demo_service_provider_transmits_what_it_is_asked_for
    start_demo
    created = send_json(:post, "/demo/scim/Users",
                        { "userName" => "carol", "externalId" => "carol", "emails" => ["carol@example.com"] })

    assert_equal 201, created.status
    assert json.key?("set")
    eventually("carol is mirrored") { @directory.all.map { |u| [u.user_name, u.external_id] } == [%w[carol carol]] }
    id = @directory.all.first.id

    send_json(:patch, "/demo/scim/Users/#{id}",
              { "Operations" => [{ "op" => "replace", "path" => "displayName", "value" => "Carol Davis" }] })
    eventually("carol is patched") { @directory.find(id).version == "2" }

    assert_equal "Carol Davis", @directory.find(id).display_name
    send_json(:put, "/demo/scim/Users/#{id}", { "userName" => "cdavis", "emails" => [{ "value" => "cd@example.com" }] })
    eventually("carol is replaced") { @directory.find(id).version == "3" }
    carol = @directory.find(id)

    assert_equal ["cdavis", ["cd@example.com"]], [carol.user_name, carol.emails]
    get "/demo/scim/events"

    assert_equal 200, last_response.status
    assert_includes last_response.body, EasySsf::EventTypes::SCIM_PROV_CREATE_FULL
    # an event about a user the directory does not have is transmitted, and logged by the handler
    assert_equal "/Users/nobody", @application.demo.deactivate("/Users/nobody").dig("claims", "sub_id", "uri")
  end

  def test_rejects_a_body_that_is_not_a_json_object
    start_demo
    post "/demo/scim/Users", "[1", "CONTENT_TYPE" => "application/json"

    assert_equal 400, last_response.status
    assert_empty @application.demo.transmitted
  end

  def test_answers_503_until_the_receiver_has_registered_its_stream
    @application = build(@transmitter, demo: true) # the receiver is not started
    @app = @application.rack
    post "/demo/scim/Users", '{"userName": "dave"}', "CONTENT_TYPE" => "application/json"

    assert_equal 503, last_response.status
    assert_includes json["error"], "has not registered its stream yet"
    refute last_response.headers.key?("location")
    post "/demo/scim/Users/1/activate"

    assert_equal 503, last_response.status
    assert_raises(DemoScimProvider::NotReadyError) { @application.demo.delete(DemoScimProvider::ALICE) }
    assert_empty @application.demo.transmitted
    assert_equal 0, @transmitter.queued_set_count

    @application.receiver.start
    eventually("the receiver registers its stream") { @application.demo.ready? }
    post "/demo/scim/Users", '{"userName": "dave"}', "CONTENT_TYPE" => "application/json"

    assert_equal 201, last_response.status
    eventually("dave is mirrored") { @application.directory.all.map(&:user_name) == ["dave"] }
  end

  def test_plays_the_life_of_two_users
    start_demo
    @application.demo.play(pause: 0)

    assert_equal 7, @application.demo.transmitted.size
    eventually("every SET is acknowledged") { @transmitter.acknowledged_sets.size == 7 }
    alice = @directory.find(DemoScimProvider::ALICE.delete_prefix("/Users/"))

    assert_equal ["Alice Baker", %w[alice@example.com alice.baker@home.example], false, "2", "alice"],
                 [alice.display_name, alice.emails, alice.active, alice.version, alice.external_id]
    assert_equal [alice], @directory.all, "bob was replaced and deleted"
    assert_empty @transmitter.reported_errors
  end

  def test_the_scripted_demo_waits_for_the_stream_of_the_receiver
    @application = build(@transmitter, demo: true)
    demo = @application.demo
    demo.start_playing(pause: 0)
    EasySsf::Testing.during(duration: 0.05, what: "nothing is transmitted without a stream") do
      demo.transmitted.empty?
    end

    @application.receiver.start
    eventually("the demo played") { demo.transmitted.size == 7 }
    eventually("the directory has the result") do
      @application.directory.all.map { |user| [user.user_name, user.active] } == [["alice", false]]
    end
  end

  def test_the_scripted_demo_can_be_stopped_while_it_waits
    start_demo
    demo = @application.demo
    demo.start_playing(pause: 60)
    eventually("the first step") { demo.transmitted.size == 1 }
    demo.stop

    assert_equal 1, demo.transmitted.size

    # and while it waits for a stream that never comes
    waiting = build(EasySsf::Testing::TestTransmitter.new(host: "other.example"), demo: true).demo
    waiting.start_playing
    waiting.stop

    assert_empty waiting.transmitted
  end
end
