# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The legacy profile of the drafts before SSF 1.0 (SSE with CAEP events), for the receivers that
# never moved on. +tests/test_legacy_profile.py+ of the Python port, the tests of
# +SsfLegacyProfileTests+ of the Java proof of concept.
class TransmitterLegacyProfileTest < Minitest::Test
  include TransmitterSupport

  TENANT = "https://transmitter.example/tenants/one"
  LEGACY_METADATA = "https://transmitter.example/.well-known/sse-configuration/tenants/one"
  LEGACY_POLL = EasySsf::DeliveryMethod::POLL.legacy_uri
  LEGACY_PUSH = EasySsf::DeliveryMethod::PUSH.legacy_uri
  SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
  CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
  ALICE_MAIL = EasySsf::Subjects.email("alice@example.com").freeze

  # A transmitter whose receiver +receiver+ is registered with the legacy profile, and whose
  # receiver +other+ is not registered at all.
  def transmitter(*profiles)
    new_fixture(issuer: TENANT, profiles: profiles,
                registrations: [ReceiverRegistration.new(name: "receiver", profile: Profile::SSE_CAEP)])
  end

  def both
    transmitter(Profile::SSF_1_0, Profile::SSE_CAEP)
  end

  def event(name, payload)
    Caep::Event.of(name, payload)
  end

  def call(fixture, method, path, body = nil, token = TOKEN)
    fixture.call(method, path, body, token: token, url: "#{TENANT}#{path}")
  end

  def created(fixture, body, token = TOKEN)
    response = call(fixture, "POST", "/streams", body, token)

    assert_equal 201, response.status, response.body
    JSON.parse(response.body)
  end

  def polled(fixture, stream, token = TOKEN)
    response = call(fixture, "POST", "/poll/#{stream["stream_id"]}", {}, token)

    assert_equal 200, response.status, response.body
    JSON.parse(response.body)["sets"].values.map { |encoded| EasySsf::Testing.claims_of(encoded) }
  end

  # a transmitter that does not speak it

  def test_transmitter_that_does_not_speak_the_legacy_profile_has_nothing_of_it
    current = transmitter(Profile::SSF_1_0)

    refute current.endpoints.handles?(LEGACY_METADATA)
    refute current.endpoints.permits_cross_origin?(LEGACY_METADATA)
    assert_equal 404, current.call("GET", "", token: nil, url: LEGACY_METADATA).status
    assert_nil current.transmitter.sse_metadata
    # also not for a receiver that is registered with it
    assert_equal 400, call(current, "POST", "/streams", { "delivery" => { "method" => LEGACY_POLL } }).status
  end

  def test_transmitter_that_does_not_speak_the_legacy_profile_sends_no_set_in_its_shape
    # the registration of a receiver may say the drafts where the transmitter does not speak
    # them. Its SETs are the ones of SSF 1.0: a SET without sub_id is one of the drafts and
    # nothing a transmitter of SSF 1.0 sends
    current = transmitter(Profile::SSF_1_0)
    stream = created(current, { "delivery" => { "method" => DeliveryMethod::POLL.uri } })
    current.transmitter.publish(event("CaepSessionRevoked", { "event_timestamp" => 1_798_000_000 }), ALICE_MAIL)
    sets = polled(current, stream)

    assert_equal 1, sets.length
    assert sets.first.key?("sub_id")
    assert sets.first.key?("txn")
    refute sets.first["events"][SESSION_REVOKED].key?("subject")
  end

  def test_receiver_of_ssf_does_not_get_the_names_of_the_drafts
    refused = call(both, "POST", "/streams", { "delivery" => { "method" => LEGACY_POLL } }, OTHER_TOKEN)

    assert_equal 400, refused.status
    assert_includes refused.body, "urn:ietf:rfc:8936"
  end

  # a transmitter that speaks it

  def test_legacy_metadata_is_the_metadata_without_what_the_drafts_did_not_have
    fixture = both

    assert_equal LEGACY_METADATA, fixture.transmitter.settings.sse_metadata_url
    assert LEGACY_METADATA.end_with?("#{Settings::SSE_WELL_KNOWN_PATH}/tenants/one")
    assert fixture.endpoints.handles?(LEGACY_METADATA)
    assert fixture.endpoints.permits_cross_origin?(LEGACY_METADATA)
    response = fixture.call("GET", "", token: nil, url: LEGACY_METADATA)

    assert_equal 200, response.status
    legacy = JSON.parse(response.body)

    %w[spec_version status_endpoint authorization_schemes default_subjects].each do |member|
      refute legacy.key?(member), member
    end

    assert_equal TENANT, legacy["issuer"]
    assert_equal "#{TENANT}/jwks", legacy["jwks_uri"]
    assert_equal "#{TENANT}/streams", legacy["configuration_endpoint"]
    assert_equal "#{TENANT}/verify", legacy["verification_endpoint"]
    assert_equal ["https://schemas.openid.net/secevent/risc/delivery-method/push",
                  "https://schemas.openid.net/secevent/risc/delivery-method/poll"],
                 legacy["delivery_methods_supported"]
    # and the metadata of SSF 1.0 is what it was
    current = fixture.transmitter.metadata

    %w[spec_version status_endpoint authorization_schemes default_subjects].each do |member|
      assert current.key?(member), "#{member} is missing"
    end

    assert_equal %w[urn:ietf:rfc:8935 urn:ietf:rfc:8936], current["delivery_methods_supported"]
    # anything else that is well known is nothing of the transmitter
    refute fixture.endpoints.handles?("https://transmitter.example/.well-known/openid-configuration/tenants/one")
  end

  def test_legacy_receiver_gets_its_stream_and_its_sets_in_the_shape_of_the_drafts
    fixture = both
    # a receiver of the drafts sends what it thinks is its to say; iss and aud are the
    # transmitter's all the same
    legacy_stream = created(fixture, { "iss" => "https://somebody.example", "aud" => "somebody",
                                       "format" => "iss_sub", "delivery" => { "method" => LEGACY_POLL } })

    assert_equal TENANT, legacy_stream["iss"]
    assert_includes ["receiver", ["receiver"]], legacy_stream["aud"]
    # the name it used is the name it gets back, also when it reads the stream again
    assert_equal LEGACY_POLL, legacy_stream["delivery"]["method"]
    assert_equal "#{TENANT}/poll/#{legacy_stream["stream_id"]}", legacy_stream["delivery"]["endpoint_url"]
    current_stream = created(fixture, { "delivery" => { "method" => DeliveryMethod::POLL.uri } }, OTHER_TOKEN)

    assert_equal DeliveryMethod::POLL.uri, current_stream["delivery"]["method"]

    user_and_session = Subjects.complex_subject(user: Subjects.iss_sub("https://idp.example", "alice"),
                                                session: Subjects.opaque("sid-1"))
    fixture.transmitter.publish(event("CaepSessionRevoked", { "event_timestamp" => 1_798_000_000 }),
                                user_and_session)
    fixture.transmitter.publish(
      event("CaepCredentialChange", { "credential_type" => "password", "change_type" => "update" }), ALICE_MAIL
    )

    legacy = polled(fixture, legacy_stream)

    assert_equal 2, legacy.length
    legacy.each do |claims|
      refute claims.key?("sub_id")
      refute claims.key?("txn")
      assert_equal TENANT, claims["iss"]
      refute_nil claims["jti"]
    end
    revoked = legacy[0]["events"][SESSION_REVOKED]

    assert_equal 1_798_000_000, revoked["event_timestamp"]
    # the members of a complex subject, side by side
    assert_equal %w[session user], revoked["subject"].keys.sort
    assert_equal({ "format" => "opaque", "id" => "sid-1" }, revoked["subject"]["session"])
    changed = legacy[1]["events"][CREDENTIAL_CHANGE]

    assert_equal "password", changed["credential_type"]
    # a simple subject is the user
    assert_equal({ "user" => { "format" => "email", "email" => "alice@example.com" } }, changed["subject"])

    # the receiver of SSF 1.0 got the same events as SSF 1.0 has them
    current = polled(fixture, current_stream, OTHER_TOKEN)

    assert_equal 2, current.length
    assert current[0].key?("sub_id")
    assert current[0].key?("txn")
    refute current[0]["events"][SESSION_REVOKED].key?("subject")
  end

  def test_legacy_receiver_that_asks_to_be_pushed_to_is_pushed_to
    fixture = both
    stream = created(fixture, { "delivery" => { "method" => LEGACY_PUSH, "endpoint_url" => PUSH_URL } })

    assert_equal LEGACY_PUSH, stream["delivery"]["method"]
    assert_predicate fixture.transmitter.stream_store.find(TENANT, stream["stream_id"]), :push?
    fixture.transmitter.publish(event("CaepSessionRevoked", { "event_timestamp" => 1_798_000_000 }), ALICE_MAIL)

    # pushed, not left for a poll nobody makes
    assert_equal 1, fixture.transmitter.drain
    assert_equal [PUSH_URL], fixture.pusher.pushed.map(&:first)
    pushed = EasySsf::Testing.claims_of(fixture.pusher.pushed[0][2])

    refute pushed.key?("sub_id")
    assert_equal "email", pushed["events"][SESSION_REVOKED]["subject"]["user"]["format"]
    assert_equal 404, call(fixture, "POST", "/poll/#{stream["stream_id"]}", {}).status
  end

  def test_legacy_receiver_gets_the_events_about_its_stream_in_the_shape_of_the_drafts
    fixture = both
    stream = created(fixture, { "delivery" => { "method" => LEGACY_POLL } })

    assert_equal 204, call(fixture, "POST", "/verify", { "stream_id" => stream["stream_id"], "state" => "s" }).status
    sets = polled(fixture, stream)

    assert_equal 1, sets.length
    refute sets.first.key?("sub_id")
    assert_equal [{ "state" => "s",
                    "subject" => { "user" => { "format" => "opaque", "id" => stream["stream_id"] } } }],
                 sets.first["events"].values
  end

  def test_registration_keeps_its_profile_where_it_is_kept
    fixture = both

    assert_same Profile::SSE_CAEP, fixture.transmitter.receiver_registration("receiver").profile
    fixture.transmitter.registrations.save(TENANT, ReceiverRegistration.new(name: "current"))

    assert_same Profile::SSF_1_0, fixture.transmitter.receiver_registration("current").profile
  end
end
