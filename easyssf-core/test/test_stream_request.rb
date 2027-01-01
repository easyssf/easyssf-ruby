# frozen_string_literal: true

require "test_helper"
require "easy_ssf"

# +SsfStreamRequestTests+ and +SsfStreamStatusTests+ of the Java library,
# +tests/test_stream_request.py+ of the Python port. What is absent is +nil+ here, <tt>""</tt> in
# Python, and a duration is a number of seconds.
class StreamRequestTest < Minitest::Test
  include EasySsf

  PUSH_ENDPOINT = "https://receiver.example/push"
  PUSH = { "method" => EasySsf::PUSH_URI, "endpoint_url" => PUSH_ENDPOINT }.freeze
  PRIORITY = "https://vendor.example/priority"

  def refused(claims)
    error = assert_raises(StreamRequestError) { StreamRequest.parse(claims) }

    assert_equal "#{error.member} ", error.message[0, error.member.length + 1]
    error.member
  end

  def refused_with(text, &)
    assert_includes assert_raises(ArgumentError, &).message, text
  end

  # what must be refused

  def test_parse_refuses_members_of_the_wrong_type
    assert_equal "delivery", refused({ "delivery" => "poll" })
    assert_equal "delivery.method", refused({ "delivery" => {} })
    assert_equal "delivery.method", refused({ "delivery" => { "method" => 8936 } })
    assert_equal "events_requested", refused({ "events_requested" => "CaepSessionRevoked" })
    assert_equal "events_requested", refused({ "events_requested" => ["CaepSessionRevoked", 1] })
    assert_equal "description", refused({ "description" => 1 })
  end

  def test_parse_refuses_a_push_delivery_without_an_absolute_endpoint
    assert_equal "delivery.endpoint_url", refused({ "delivery" => { "method" => PUSH_URI } })
    ["", "receiver.example/push", "/push", "https://", "not a url", 1].each do |endpoint|
      assert_equal "delivery.endpoint_url",
                   refused({ "delivery" => { "method" => PUSH_URI, "endpoint_url" => endpoint } }), endpoint.inspect
    end
    with_header = { "delivery" => PUSH.merge("authorization_header" => ["Bearer secret"]) }

    assert_equal "delivery.authorization_header", refused(with_header)
  end

  def test_parse_asks_for_the_endpoint_of_a_push_delivery_under_its_legacy_name_as_well
    assert_equal "delivery.endpoint_url", refused({ "delivery" => { "method" => LEGACY_PUSH_URI } })
    polled = StreamRequest.parse({ "delivery" => { "method" => LEGACY_POLL_URI } }).delivery

    assert_predicate polled, :poll?
    assert_predicate polled, :legacy_method?
  end

  def test_property_the_specification_defines_is_no_additional_one
    %w[stream_id iss aud events_supported events_requested events_delivered delivery min_verification_interval
       inactivity_timeout description].each do |name|
      refused_with(name) { StreamRequest.new(properties: { name => "value" }) }
      refused_with(name) { StreamRequest.new.with_property(name, "value") }
    end
    assert_raises(ArgumentError) { StreamRequest.new.with_property(" ", "value") }
    %w[method endpoint_url authorization_header].each do |name|
      refused_with(name) { StreamDelivery.poll.with_property(name, "value") }
    end
  end

  def test_configuration_needs_its_stream_and_issuer
    request = StreamRequest.poll
    refused_with("stream_id") do
      StreamConfiguration.of(request, stream_id: "", issuer: "https://transmitter.example")
    end
    refused_with("issuer") { StreamConfiguration.of(request, stream_id: "stream-1", issuer: " ") }
  end

  # what is read and written

  def test_parse_does_not_look_at_what_the_transmitter_supplies
    request = StreamRequest.parse({ "stream_id" => 1, "iss" => [], "events_delivered" => "all", "delivery" => PUSH })

    assert_equal ["delivery"], request.claims.keys
  end

  def test_parse_keeps_a_delivery_method_it_does_not_know
    delivery = StreamRequest.parse({ "delivery" => { "method" => "urn:example:other" } }).delivery

    assert_equal "urn:example:other", delivery.method
    assert_equal "urn:example:other", delivery.method_uri
    assert_nil delivery.delivery_method
    refute_predicate delivery, :push?
    refute_predicate delivery, :poll?
    # Ruby only: with a name it is Object#method still
    assert_equal "urn:example:other", delivery.method(:method_uri).call
  end

  def test_what_is_not_named_is_not_the_same_as_empty
    empty = StreamRequest.parse({})

    assert_nil empty.delivery
    assert_nil empty.events_requested
    assert_nil empty.description
    assert_empty empty.claims
    none = StreamRequest.parse({ "events_requested" => [] })

    assert_empty none.events_requested
    assert_equal ["events_requested"], none.claims.keys
  end

  def test_factories_build_what_a_receiver_sends
    push = StreamRequest.push(
      PUSH_ENDPOINT, authorization_header: "Bearer secret",
                     events_requested: ["CaepSessionRevoked", EventTypes::CAEP_SESSION_REVOKED], description: "test"
    )

    assert_equal(
      { "delivery" => PUSH.merge("authorization_header" => "Bearer secret"),
        "events_requested" => [EventTypes::CAEP_SESSION_REVOKED], "description" => "test" }, push.claims
    )
    assert_equal push, StreamRequest.parse(push.claims)
    poll = StreamRequest.poll(events_requested: ["RiscAccountDisabled"])

    assert_equal({ "delivery" => { "method" => POLL_URI }, "events_requested" => [EventTypes::RISC_ACCOUNT_DISABLED] },
                 poll.claims)
    assert_predicate push, :frozen?
    assert_predicate push.events_requested, :frozen?
  end

  def test_merge_replaces_only_what_the_changes_name
    current = StreamRequest.push(PUSH_ENDPOINT, authorization_header: "Bearer secret",
                                                events_requested: ["CaepSessionRevoked"], description: "first")
    described = current.merge(StreamRequest.new(description: "second"))

    assert_equal "second", described.description
    assert_equal current.delivery, described.delivery
    assert_equal current.events_requested, described.events_requested
    # the delivery is replaced as a whole: the header does not survive a new one
    polled = current.merge(StreamRequest.new(delivery: StreamDelivery.poll))

    assert_nil polled.delivery.authorization_header
    assert_equal "first", polled.description
  end

  # What a transmitter defines for itself: sent as it is, with the request and with its
  # delivery, and not read from what a peer sent.
  def test_additional_properties_are_sent_as_they_are
    request = StreamRequest.new(
      delivery: StreamDelivery.push(PUSH_ENDPOINT).with_property("https://vendor.example/batch", 10),
      events_requested: ["CaepSessionRevoked"],
      properties: { PRIORITY => "high", "https://vendor.example/labels" => %w[a b] }
    )

    assert_equal [PRIORITY, "https://vendor.example/labels"], request.additional_properties.keys
    assert_equal "high", request.claims[PRIORITY]
    assert_equal %w[a b], request.claims["https://vendor.example/labels"]
    assert_equal PUSH.merge("https://vendor.example/batch" => 10), request.claims["delivery"]

    # taken out again, and added to a request a factory made
    assert_equal ["https://vendor.example/labels"], request.with_property(PRIORITY, nil).additional_properties.keys
    low = StreamRequest.poll(events_requested: ["CaepSessionRevoked"]).with_property(PRIORITY, "low")

    assert_equal "low", low.claims[PRIORITY]
    assert low.claims.key?("events_requested")
    assert_equal StreamDelivery.poll, StreamDelivery.poll.with_property("x", 1).with_property("x", nil)

    # an update changes the ones it names
    merged = request.merge(StreamRequest.new(properties: { PRIORITY => "low" })).additional_properties

    assert_equal "low", merged[PRIORITY]
    assert merged.key?("https://vendor.example/labels")

    # what a peer sent is read without them
    assert_empty StreamRequest.from_claims(request.claims).additional_properties
    assert_empty StreamRequest.parse(request.claims).additional_properties
    assert_empty StreamDelivery.from_claims(request.claims["delivery"]).additional_properties
    # their values may be secrets
    assert_includes request.inspect, PRIORITY
    refute_includes request.inspect, "high"
  end

  def test_authorization_header_is_not_printed
    request = StreamRequest.push(PUSH_ENDPOINT, authorization_header: "Bearer secret")

    refute_includes request.inspect, "secret"
    assert_includes request.inspect, "(set)"
    refute_includes request.delivery.inspect, "secret"
    refute_includes StreamConfiguration.new(request.claims).inspect, "secret"
  end

  def test_configuration_is_built_from_the_request_and_leaves_the_header_out
    request = StreamRequest.push(
      PUSH_ENDPOINT, authorization_header: "Bearer secret",
                     events_requested: ["CaepSessionRevoked", "https://example.com/unknown"], description: "test"
    )
    configuration = StreamConfiguration.of(
      request, stream_id: "stream-1", issuer: "https://transmitter.example", audience: ["https://receiver.example"],
               events_supported: %w[CaepSessionRevoked CaepCredentialChange], min_verification_interval: 30
    )

    assert_equal %w[stream_id iss aud delivery events_supported events_requested events_delivered description
                    min_verification_interval], configuration.claims.keys
    assert_equal "stream-1", configuration.stream_id
    assert_equal StreamDelivery.push(PUSH_ENDPOINT), configuration.delivery
    assert_equal [EventTypes::CAEP_SESSION_REVOKED, "https://example.com/unknown"], configuration.events_requested
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], configuration.events_delivered
    assert_equal 30, configuration.min_verification_interval
    assert_nil configuration.inactivity_timeout
    # the request read back is the one of the receiver, but for the header
    assert_equal StreamRequest.push(PUSH_ENDPOINT, events_requested: request.events_requested, description: "test"),
                 configuration.request
  end

  def test_stream_without_requested_events_delivers_what_is_supported_and_is_polled
    configuration = StreamConfiguration.of(
      StreamRequest.new, stream_id: "stream-1", issuer: "https://transmitter.example",
                         events_supported: ["CaepSessionRevoked"]
    )

    refute configuration.claims.key?("events_requested")
    refute configuration.claims.key?("description")
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], configuration.events_delivered
    assert_equal StreamDelivery.poll, configuration.delivery
  end

  def test_stream_does_not_satisfy_a_request_that_differs
    stream = StreamConfiguration.new(
      { "delivery" => PUSH, "events_requested" => [EventTypes::CAEP_SESSION_REVOKED], "description" => "first" }
    )
    revoked = ["CaepSessionRevoked"]

    refute stream.satisfies?(StreamRequest.poll(events_requested: revoked))
    refute stream.satisfies?(StreamRequest.push("https://other.example/push", events_requested: revoked))
    refute stream.satisfies?(StreamRequest.push(PUSH_ENDPOINT, events_requested: ["CaepCredentialChange"]))
    # the transmitter does not say which header it sends
    refute stream.satisfies?(
      StreamRequest.push(PUSH_ENDPOINT, authorization_header: "Bearer secret", events_requested: revoked)
    )
    refute StreamConfiguration.new({}).satisfies?(StreamRequest.poll)
    # or sends another one than the receiver asks for, of the same length or not
    authorized = StreamConfiguration.new(
      { "delivery" => PUSH.merge("authorization_header" => "Bearer secret"),
        "events_requested" => [EventTypes::CAEP_SESSION_REVOKED] }
    )

    ["Bearer secreT", "Bearer secret2", "Bearer", "Bearer s\u00e9cret"].each do |other|
      refute authorized.satisfies?(
        StreamRequest.push(PUSH_ENDPOINT, authorization_header: other, events_requested: revoked)
      ), other
    end

    assert authorized.satisfies?(
      StreamRequest.push(PUSH_ENDPOINT, authorization_header: "Bearer secret", events_requested: revoked)
    )
  end

  def test_stream_does_not_satisfy_a_request_with_other_additional_properties
    options = "https://vendor.example/options"
    batch = "https://vendor.example/batch"
    stream = StreamConfiguration.new(
      { "delivery" => PUSH.merge(batch => 10), "events_requested" => [], PRIORITY => "high",
        options => { "retries" => 3, "regions" => %w[eu us], "strict" => true } }
    )
    request = StreamRequest.push(PUSH_ENDPOINT)

    refute stream.satisfies?(request.with_property(PRIORITY, "low"))
    # one the transmitter does not return may be another than the one it has
    refute stream.satisfies?(request.with_property("https://vendor.example/unknown", "x"))
    refute stream.satisfies?(
      request.with_property(options, { "retries" => 4, "regions" => %w[eu us], "strict" => true })
    )
    refute stream.satisfies?(
      request.with_property(options, { "retries" => 3, "regions" => %w[us eu], "strict" => true })
    )
    # true is not the number 1
    refute stream.satisfies?(request.with_property(options, { "retries" => 3, "regions" => %w[eu us], "strict" => 1 }))
    push = StreamDelivery.push(PUSH_ENDPOINT)

    refute stream.satisfies?(StreamRequest.new(delivery: push.with_property(batch, 20)))
    refute stream.satisfies?(StreamRequest.new(delivery: push.with_property("https://vendor.example/unknown", true)))

    # as they are, whatever type a number was read as
    same = { "strict" => true, "regions" => %w[eu us], "retries" => 3.0 }

    assert stream.satisfies?(request.with_property(PRIORITY, "high").with_property(options, same))
    assert stream.satisfies?(StreamRequest.new(delivery: push.with_property(batch, 10.0)))
  end

  def test_stream_satisfies_a_request_for_what_it_is
    stream = StreamConfiguration.new(
      { "delivery" => PUSH.merge("authorization_header" => "Bearer secret"),
        "events_requested" => [EventTypes::CAEP_SESSION_REVOKED], "description" => "first" }
    )
    revoked = ["CaepSessionRevoked"]

    assert stream.satisfies?(StreamRequest.push(PUSH_ENDPOINT, authorization_header: "Bearer secret",
                                                               events_requested: revoked, description: "other"))
    assert stream.satisfies?(StreamRequest.push(PUSH_ENDPOINT, events_requested: revoked))
    # what the request does not name is not compared
    assert stream.satisfies?(StreamRequest.new)
    # the poll endpoint is the transmitter's
    polled = StreamConfiguration.new(
      { "delivery" => { "method" => POLL_URI, "endpoint_url" => "https://transmitter.example/poll/1" },
        "events_requested" => [] }
    )

    assert polled.satisfies?(StreamRequest.poll)
  end

  def test_transmitter_supplied_members_of_an_update_have_to_match
    stream = StreamConfiguration.of(
      StreamRequest.poll, stream_id: "stream-1", issuer: "https://transmitter.example",
                          audience: ["https://receiver.example"], events_supported: ["CaepSessionRevoked"]
    )

    assert_equal "iss", stream.mismatch_of_transmitter_supplied({ "iss" => "https://other.example" })
    assert_equal "aud", stream.mismatch_of_transmitter_supplied({ "aud" => "https://other.example" })
    assert_equal "events_supported", stream.mismatch_of_transmitter_supplied({ "events_supported" => [] })
    assert_equal "events_delivered", stream.mismatch_of_transmitter_supplied({ "events_delivered" => ["x"] })
    assert_nil stream.mismatch_of_transmitter_supplied(stream.claims)
    # an audience may come back as a string
    assert_nil stream.mismatch_of_transmitter_supplied({ "aud" => "https://receiver.example" })
    assert_nil stream.mismatch_of_transmitter_supplied({ "description" => "other" })
  end

  def test_lenient_reading_leaves_out_what_it_cannot_read
    stream = StreamConfiguration.new(
      { "delivery" => { "method" => PUSH_URI, "endpoint_url" => 7 }, "events_requested" => "CaepSessionRevoked",
        "min_verification_interval" => "soon", "inactivity_timeout" => true }
    )

    assert_equal PUSH_URI, stream.delivery_method_uri
    assert_nil stream.delivery_endpoint_url
    assert_empty stream.events_requested
    assert_nil stream.min_verification_interval
    assert_nil stream.inactivity_timeout
    assert_nil StreamConfiguration.new({ "delivery" => "poll" }).delivery
    assert_empty StreamConfiguration.new(nil).request.claims
    assert_equal 3600, StreamConfiguration.new({ "inactivity_timeout" => 3600 }).inactivity_timeout
  end

  def test_property_that_is_null_is_one_that_is_not_asked_for
    # of a delivery, however it is made
    delivery = StreamDelivery.new(POLL_URI, properties: { "option" => nil, "other" => "value" })

    assert_equal ["other"], delivery.additional_properties.keys
    assert_empty delivery.with_property("other", nil).additional_properties
    # and of a stream
    claims = { "delivery" => { "method" => POLL_URI }, "https://vendor.example/option" => nil }

    assert_empty StreamRequest.parse(claims).additional_properties
    request = StreamRequest.new(properties: { "https://vendor.example/option" => nil })

    assert_empty request.additional_properties
    assert_empty request.claims
    # so a stream that has no such member satisfies the request
    assert StreamConfiguration.new({ "delivery" => { "method" => POLL_URI } }).satisfies?(
      StreamRequest.new(delivery: delivery.with_property("other", nil),
                        properties: { "https://vendor.example/option" => nil })
    )
  end

  # What Kernel#warn wrote, with the deprecation warnings on.
  def deprecations(&)
    before = Warning[:deprecated]
    Warning[:deprecated] = true
    _, warnings = capture_io(&)
    warnings
  ensure
    Warning[:deprecated] = before
  end

  def test_deprecated_factories_of_the_configuration_build_what_the_request_does
    arguments = { authorization_header: "Bearer secret", events_requested: ["CaepSessionRevoked"], description: "test" }
    push = nil
    warnings = deprecations { push = StreamConfiguration.push(PUSH_ENDPOINT, **arguments) }

    assert_includes warnings, "StreamRequest.push"
    assert_equal StreamRequest.push(PUSH_ENDPOINT, **arguments).claims, push.claims
    poll = nil
    warnings = deprecations { poll = StreamConfiguration.poll(events_requested: ["CaepSessionRevoked"]) }

    assert_includes warnings, "StreamRequest.poll"
    assert_equal StreamRequest.poll(events_requested: ["CaepSessionRevoked"]).claims, poll.claims
  end

  # delivery methods, profile and version

  def test_legacy_delivery_method_names_are_push_and_poll
    assert_same DeliveryMethod::PUSH, DeliveryMethod.from_uri(LEGACY_PUSH_URI)
    assert_same DeliveryMethod::POLL, DeliveryMethod.from_uri(LEGACY_POLL_URI)
    assert_equal "https://schemas.openid.net/secevent/risc/delivery-method/push", DeliveryMethod::PUSH.legacy_uri
    assert_equal "https://schemas.openid.net/secevent/risc/delivery-method/poll", DeliveryMethod::POLL.legacy_uri
    legacy = StreamConfiguration.new(
      { "delivery" => { "method" => LEGACY_PUSH_URI, "endpoint_url" => PUSH_ENDPOINT } }
    ).delivery

    assert_predicate legacy, :push?
    refute_predicate legacy, :poll?
    assert_predicate legacy, :legacy_method?
    assert_same DeliveryMethod::PUSH, legacy.delivery_method
    refute_predicate StreamDelivery.poll, :legacy_method?
    assert_equal [Profile::SSF_1_0, Profile::SSE_CAEP], Profile.values
  end

  def version(spec_version)
    claims = spec_version.nil? ? {} : { "spec_version" => spec_version }
    TransmitterMetadata.new("https://transmitter.example", nil, claims).version
  end

  def test_spec_version_of_a_transmitter
    assert_same SpecVersion::SSF_1_0, version("1_0")
    refute_predicate SpecVersion::SSF_1_0, :draft?
    assert_same SpecVersion::SSF_1_0_ID2, version("1_0-ID2")
    assert_predicate SpecVersion::SSF_1_0_ID2, :draft?
    # a transmitter that names none is taken to implement the first draft (SSF 1.0, section 7.1)
    assert_same SpecVersion::SSF_1_0_ID1, version(nil)
    assert_nil version("2_0")
    assert_equal "1_0-ID3", SpecVersion::SSF_1_0_ID3.to_s
  end

  # SsfStreamStatusTests

  def test_status_that_is_none_of_the_specification_has_no_state
    status = StreamStatus.new(stream_id: "stream-1", status: "suspended", reason: "maintenance")

    assert_equal "suspended", status.status
    assert_nil status.state
    refute(status.enabled? || status.paused? || status.disabled?)
  end

  def test_status_of_the_specification_is_its_state
    enabled = StreamStatus.new(stream_id: "s", status: "enabled")

    assert_same StreamState::ENABLED, enabled.state
    assert_predicate enabled, :enabled?
    assert_predicate StreamStatus.new(stream_id: "s", status: "paused"), :paused?
    assert_predicate StreamStatus.new(stream_id: "s", status: StreamState::DISABLED), :disabled?
    assert_equal %w[enabled paused disabled], StreamState.names
    assert_nil StreamState.from_value("Enabled")
  end

  def test_status_is_read_from_the_members_of_a_response_and_written_back
    claims = { "stream_id" => "stream-1", "status" => "paused", "reason" => "maintenance" }
    status = StreamStatus.from_claims(claims)

    assert_equal StreamStatus.new(stream_id: "stream-1", status: "paused", reason: "maintenance"), status
    assert_equal claims, status.claims
    assert_equal({ "stream_id" => "stream-1", "status" => "enabled" },
                 StreamStatus.new(stream_id: "stream-1", status: "enabled").claims)
    assert_nil StreamStatus.from_claims(nil)
    assert_equal StreamStatus.new(stream_id: nil, status: nil), StreamStatus.from_claims({ "status" => 1 })
  end

  def test_name_of_an_event_family_asks_for_all_its_event_types_and_is_no_event_type_from_a_peer
    # what an application asks for
    request = StreamRequest.new(events_requested: %w[risc CaepSessionRevoked])
    risc = EventTypes.of_family(EventFamily::RISC)

    assert_empty risc - request.events_requested
    assert_includes request.events_requested, EventTypes::CAEP_SESSION_REVOKED
    refute_includes request.events_requested, "risc"
    assert_equal risc, StreamRequest.poll(events_requested: ["risc"]).events_requested
    # what a peer sent is event types: the name of a family is not expanded
    claims = { "delivery" => { "method" => POLL_URI }, "events_requested" => %w[risc CaepSessionRevoked] }
    as_sent = ["risc", EventTypes::CAEP_SESSION_REVOKED]

    assert_equal as_sent, StreamRequest.parse(claims).events_requested
    assert_equal as_sent, StreamRequest.from_claims(claims).events_requested
    # and stays what it is when the request is changed
    parsed = StreamRequest.parse(claims)

    assert_equal as_sent, parsed.with_property("vendor", 1).events_requested
    assert_equal as_sent, parsed.merge(StreamRequest.new(description: "x")).events_requested
    assert_equal as_sent, StreamRequest.new(description: "x").merge(parsed).events_requested
  end

  def test_endpoint_with_user_information_is_refused_and_read_as_not_named_from_what_is_kept
    # nothing of SSF logs in with a password in a URL: a push is authorized with the
    # authorization_header of the stream (SSF 1.0, section 6.1.1)
    url = "https://user:s3cr3t@receiver.example/push"
    refused_with("user information") { StreamRequest.push(url) }
    refused_with("user information") { StreamDelivery.push(url) }
    refused_with("user information") { StreamDelivery.poll.with_endpoint_url(url) }
    refused_with("user information") { StreamRequest.new(delivery: StreamDelivery.new(PUSH_URI, endpoint_url: url)) }
    claims = { "delivery" => { "method" => PUSH_URI, "endpoint_url" => url, "authorization_header" => "Bearer x" } }
    refused = assert_raises(StreamRequestError) { StreamRequest.parse(claims) }

    assert_equal "delivery.endpoint_url", refused.member
    refute_includes refused.message, "s3cr3t"
    # leniently: a stream that was taken before such an endpoint was refused is still read
    kept = StreamRequest.from_claims(claims)

    assert_predicate kept.delivery, :push?
    assert_nil kept.delivery.endpoint_url
    assert_equal "Bearer x", kept.delivery.authorization_header
    # what a transmitter returns is read as it is
    returned = StreamConfiguration.new(
      { "delivery" => { "method" => POLL_URI, "endpoint_url" => "https://u:p@idp.example/poll" } }
    )

    assert_equal "https://u:p@idp.example/poll", returned.delivery.endpoint_url
  end

  def test_name_that_is_no_event_type_is_refused_where_event_types_are_asked_for
    # a misspelled alias would be asked of a transmitter as an event type that is no URI
    ["CaepSesionRevoked", "not an event type", ""].each do |name|
      refused_with("is no event type") { StreamRequest.poll(events_requested: [name]) }
    end
    # an alias is found in any case
    assert_equal [EventTypes::CAEP_SESSION_REVOKED],
                 StreamRequest.poll(events_requested: ["caepsessionrevoked"]).events_requested
  end
end
