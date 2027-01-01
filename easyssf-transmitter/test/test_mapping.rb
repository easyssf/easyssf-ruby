# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# What the application says about who gets which event: the subject as a receiver knows it, the
# payload a receiver gets, the filter of the streams, the subjects that stand for another, and
# the largest SET. +tests/test_mapping.py+ of the Python port, the tests of
# +SsfSubjectMapperTests+, +SsfStreamEventFilterTests+ and +SsfMaxSetSizeTests+ of the Java
# proof of concept.
class TransmitterMappingTest < Minitest::Test
  include TransmitterSupport

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  ADMIN = EasySsf::Subjects.iss_sub(ISSUER, "admin-1").freeze

  # Every receiver has an identifier of its own for a user; a stranger has none.
  PAIRWISE = lambda do |context, subject|
    next nil if context.receiver == "reader"

    EasySsf::Subjects.iss_sub(ISSUER, "#{context.client_id || context.receiver}~#{subject["sub"]}")
  end
  OWN = lambda do |context, subject|
    prefix = "#{context.client_id || context.receiver}~"
    sub = subject["sub"].to_s
    sub.start_with?(prefix) ? EasySsf::Subjects.iss_sub(ISSUER, sub.delete_prefix(prefix)) : nil
  end
  ACTOR = lambda do |context, payload|
    next nil if payload.key?("secret") && context.receiver == "other"
    next payload unless payload["actor"].is_a?(Hash)

    payload.merge("actor" => context.to_receiver(payload["actor"]))
  end

  def event(payload = {})
    Caep::Event.of("CaepSessionRevoked", payload)
  end

  def mapped_fixture(**)
    new_fixture(transmitter: { subject_mapper: Transmitting.subject_mapper(PAIRWISE, OWN), event_mapper: ACTOR }, **)
  end

  def sets_of(fixture, stream_id, token = TOKEN)
    fixture.poll(stream_id, token: token)["sets"].values.map { |encoded| EasySsf::Testing.claims_of(encoded) }
  end

  def event_of(claims)
    claims["events"].values.first
  end

  def queued(fixture, event, subject)
    fixture.transmitter.publish(event, subject).queued
  end

  # who gets nothing

  def test_receiver_that_is_not_to_hear_of_a_subject_gets_no_set
    fixture = mapped_fixture
    # the reader may not create a stream: the stream of a stranger is made by hand
    fixture.transmitter.create_stream("reader", { "delivery" => { "method" => "urn:ietf:rfc:8936" } })

    assert_empty queued(fixture, event, USER)
  end

  def test_receiver_the_event_mapper_leaves_out_gets_no_set
    fixture = mapped_fixture
    acme = fixture.poll_stream
    fixture.poll_stream(token: OTHER_TOKEN)

    assert_equal 1, queued(fixture, event({ "secret" => "x" }), USER).length
    assert_equal(["receiver~user-1"], sets_of(fixture, acme).map { |claims| claims["sub_id"]["sub"] })
  end

  def test_subject_a_receiver_names_that_is_none_of_its_own_is_not_found
    fixture = mapped_fixture(default_subjects: Settings::DEFAULT_SUBJECTS_NONE)
    acme = fixture.poll_stream
    fixture.poll_stream(token: OTHER_TOKEN)
    # an identifier of another receiver, or a made up one, is none of its subjects
    %w[other~user-1 user-1].each do |sub|
      body = { "stream_id" => acme, "subject" => Subjects.iss_sub(ISSUER, sub) }
      answer = fixture.json("POST", "/subjects/add", body, status: 404)

      assert_includes answer["description"], "no such subject"
    end

    assert_empty queued(fixture, event, USER)
  end

  def test_event_that_makes_a_larger_set_than_allowed_is_refused_and_nothing_is_queued
    fixture = new_fixture
    stream_id = fixture.poll_stream
    large = event({ "reason_admin" => { "en" => "x" * Settings::DEFAULT_MAX_SET_SIZE } })
    refused = assert_raises(ArgumentError) { fixture.transmitter.publish(large, USER) }

    assert_includes refused.message, "max_set_size"
    assert_includes refused.message, Settings::DEFAULT_MAX_SET_SIZE.to_s
    assert_empty fixture.transmitter.outbox.of_stream(ISSUER, stream_id)
    assert_equal 1, queued(fixture, event({ "reason_admin" => { "en" => "x" * 1024 } }), USER).length
  end

  def test_size_that_is_not_positive_is_refused_and_the_default_is_what_the_outbox_holds_on_every_database
    error = assert_raises(ArgumentError) { Settings.new(ISSUER, max_set_size: 0) }

    assert_includes error.message, "max_set_size"
    # TEXT of MySQL and MariaDB: 65,535 bytes
    assert_equal 65_535, Settings.new(ISSUER).max_set_size
  end

  # who gets what

  def test_every_receiver_gets_the_subject_as_it_knows_it
    fixture = mapped_fixture
    acme = fixture.poll_stream
    globex = fixture.poll_stream(token: OTHER_TOKEN)
    payload = { "actor" => ADMIN, "reason" => "policy" }

    assert_equal 2, queued(fixture, event(payload), USER).length
    # two receivers, two identifiers for the one user, and never the application's own
    first = sets_of(fixture, acme).first
    second = sets_of(fixture, globex, OTHER_TOKEN).first

    assert_equal %w[receiver~user-1 other~user-1], [first["sub_id"]["sub"], second["sub_id"]["sub"]]
    # the same mapping as for sub_id, and nothing else of the payload changed
    assert_equal %w[receiver~admin-1 other~admin-1],
                 [event_of(first)["actor"]["sub"], event_of(second)["actor"]["sub"]]
    assert_equal "policy", event_of(first)["reason"]
    # what the application published is as it was
    assert_equal ADMIN, payload["actor"]
  end

  def test_event_without_payload_reaches_the_event_mapper_as_an_empty_one
    seen = []
    remember = lambda do |_context, payload|
      seen << payload
      payload
    end
    fixture = new_fixture(transmitter: { event_mapper: remember })
    stream_id = fixture.poll_stream

    assert_equal 1, queued(fixture, event, USER).length
    assert_equal [{}], seen
    assert_empty event_of(sets_of(fixture, stream_id).first)
  end

  def test_receiver_that_is_a_client_gets_the_identifier_of_its_client
    # an identity provider with pairwise identifiers: the receiver is one of its clients and
    # finds in a SET the sub of its ID tokens
    fixture = mapped_fixture(
      default_subjects: Settings::DEFAULT_SUBJECTS_NONE,
      registrations: [ReceiverRegistration.new(name: "receiver", client_id: "acme-client")]
    )
    stream_id = fixture.poll_stream
    fixture.json("POST", "/subjects/add",
                 { "stream_id" => stream_id, "subject" => Subjects.iss_sub(ISSUER, "acme-client~user-1") })

    assert_equal 1, queued(fixture, event({ "actor" => ADMIN }), USER).length
    claims = sets_of(fixture, stream_id).first

    assert_equal "acme-client~user-1", claims["sub_id"]["sub"]
    assert_equal "acme-client~admin-1", event_of(claims)["actor"]["sub"]
  end

  def test_subject_a_receiver_names_is_the_one_the_application_publishes
    # streams get the events of the subjects their receiver added, and of no other
    fixture = mapped_fixture(default_subjects: Settings::DEFAULT_SUBJECTS_NONE)
    acme = fixture.poll_stream
    fixture.poll_stream(token: OTHER_TOKEN)

    assert_empty queued(fixture, event, USER)
    # acme adds the user by the identifier it has for it
    named = { "stream_id" => acme, "subject" => Subjects.iss_sub(ISSUER, "receiver~user-1") }
    fixture.json("POST", "/subjects/add", named)

    assert_equal 1, queued(fixture, event, USER).length
    assert_equal(["receiver~user-1"], sets_of(fixture, acme).map { |claims| claims["sub_id"]["sub"] })
    fixture.json("POST", "/subjects/remove", named, status: 204)

    assert_empty queued(fixture, event, USER)
  end

  def test_events_about_a_stream_itself_keep_the_stream_as_their_subject
    fixture = mapped_fixture
    stream_id = fixture.poll_stream
    fixture.json("POST", "/verify", { "stream_id" => stream_id, "state" => "state" }, status: 204)
    claims = sets_of(fixture, stream_id).first

    assert_equal({ "format" => "opaque", "id" => stream_id }, claims["sub_id"])
    assert claims["events"].key?(EventTypes::SSF_STREAM_VERIFICATION)
  end

  def test_event_mappers_are_asked_one_after_another_until_one_keeps_the_event_back
    seen = []
    first = ->(_context, payload) { payload.key?("drop") ? nil : { "first" => true } }
    second = lambda do |_context, payload|
      seen << payload
      payload.merge("second" => true)
    end
    both = Transmitting.chain_event_mappers(first, second)

    # the second gets what the first made of the payload
    assert_equal({ "first" => true, "second" => true }, both.call(nil, { "x" => 1 }))
    assert_equal [{ "first" => true }], seen
    # and is not asked for an event the first keeps from the receiver
    assert_nil both.call(nil, { "drop" => true })
    assert_equal 1, seen.length
  end

  # the filter of the streams

  def test_stream_does_not_get_what_the_filter_refuses_although_its_receiver_registered_the_subject
    asked = []
    only_receiver = lambda do |stream, event_type, _subject|
      asked << [stream.receiver, event_type]
      stream.receiver == "receiver"
    end
    fixture = new_fixture(transmitter: { event_filter: only_receiver },
                          default_subjects: Settings::DEFAULT_SUBJECTS_NONE)
    acme = fixture.poll_stream
    globex = fixture.poll_stream(token: OTHER_TOKEN)
    fixture.json("POST", "/subjects/add", { "stream_id" => globex, "subject" => USER }, token: OTHER_TOKEN)

    # the filter is asked only for a stream that would get the event
    assert_empty queued(fixture, event, USER)
    assert_equal [["other", EventTypes::CAEP_SESSION_REVOKED]], asked
    fixture.json("POST", "/subjects/add", { "stream_id" => acme, "subject" => USER })

    assert_equal [acme], queued(fixture, event, USER).map(&:first)
  end

  # the subjects that stand for another

  def test_members_of_a_complex_subject_match_alone_and_together
    session = Subjects.opaque("s1")
    tenant = Subjects.opaque("t1")
    subject = Subjects.complex_members({ "user" => USER, "session" => session, "tenant" => tenant })
    matching = Transmitting.matching_subjects(subject)

    assert_equal subject, matching.first
    [USER, session, tenant, Subjects.complex_subject(user: USER, session: session),
     Subjects.complex_members({ "tenant" => tenant })].each do |registered|
      assert_includes matching, registered
    end
    refute_includes matching, Subjects.complex_members({ "user" => ADMIN })
    assert_equal [USER], Transmitting.matching_subjects(USER)
  end

  def test_stream_that_added_some_members_of_a_complex_subject_gets_its_events
    fixture = new_fixture(default_subjects: Settings::DEFAULT_SUBJECTS_NONE)
    stream_id = fixture.poll_stream
    registered = Subjects.complex_members({ "user" => USER, "tenant" => Subjects.opaque("t1") })
    fixture.json("POST", "/subjects/add", { "stream_id" => stream_id, "subject" => registered })
    full = Subjects.complex_members({ "user" => USER, "session" => Subjects.opaque("s1"),
                                      "tenant" => Subjects.opaque("t1") })

    assert_equal 1, queued(fixture, event, full).length
    # a registration with a member the event does not have matches nothing of it
    assert_empty queued(fixture, event, Subjects.complex_subject(user: USER, session: Subjects.opaque("s1")))
  end

  def test_origin_of_a_uri_stands_for_what_is_under_it_and_for_nothing_else
    workload = Subjects.uri("wimse://trust.example.com/workload/payment")

    assert_equal [Subjects.uri("wimse://trust.example.com"), Subjects.uri("wimse://trust.example.com/")],
                 Transmitting.uri_origin_matcher(workload)
    [
      Subjects.uri("wimse://trust.example.com"),
      Subjects.uri("wimse://trust.example.com/"),
      Subjects.uri("urn:example:thing"),
      Subjects.uri("not a uri"),
      Subjects.email("user@example.com"),
      Subjects.complex_members({ "user" => workload })
    ].each do |subject|
      assert_empty Transmitting.uri_origin_matcher(subject), subject.inspect
    end
    both = Transmitting.any_subject_matcher(Transmitting.method(:uri_origin_matcher),
                                            ->(_subject) { [Subjects.opaque("everything")] })

    assert_equal [*Transmitting.uri_origin_matcher(workload), Subjects.opaque("everything")], both.call(workload)
  end

  def test_stream_that_added_what_stands_for_a_subject_gets_its_events
    fixture = new_fixture(transmitter: { subject_matcher: Transmitting.method(:uri_origin_matcher) },
                          default_subjects: Settings::DEFAULT_SUBJECTS_NONE)
    stream_id = fixture.poll_stream
    fixture.json("POST", "/subjects/add",
                 { "stream_id" => stream_id, "subject" => Subjects.uri("wimse://trust.example.com") })

    assert_equal 1, queued(fixture, event, Subjects.uri("wimse://trust.example.com/workload/a")).length
    assert_empty queued(fixture, event, Subjects.uri("wimse://other.example.com/workload/a"))
  end

  # the largest SET

  def test_larger_set_is_made_where_the_settings_allow_it
    fixture = new_fixture(max_set_size: 256 * 1024)
    fixture.poll_stream
    large = event({ "reason_admin" => { "en" => "x" * Settings::DEFAULT_MAX_SET_SIZE } })

    assert_equal 1, queued(fixture, large, USER).length
  end
end
