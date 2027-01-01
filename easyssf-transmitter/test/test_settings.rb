# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The settings of a transmitter and where it may call out: +tests/test_settings.py+ of the
# Python port.
class TransmitterSettingsTest < Minitest::Test
  include TransmitterSupport

  # what must be refused

  def test_issuer_urls_must_not_be_built_from_is_refused
    # RFC 8414, section 2, and SSF 1.0, section 7.2: https, a host, no query, no fragment
    ["idp.example", "https://", "https:///t1", "http://idp.example", "ftp://idp.example",
     "https://idp.example?tenant=1", "https://idp.example/t1#x", "https://idp.example/t1?",
     "https://user:secret@idp.example", "https://idp.example/a b", "", nil].each do |issuer|
      refused = assert_raises(ArgumentError, issuer.inspect) { Transmitting.check_issuer(issuer) }

      refute_includes refused.message, "secret"
      assert_raises(ArgumentError, issuer.inspect) { Settings.new(issuer) }
    end
  end

  def test_push_endpoint_without_tls_or_without_a_host_is_refused
    policy = PushEndpointPolicy.standard
    [
      "http://app.example/push", "http://localhost:9001/push", "https://", "/push", "app.example/push",
      "https://user:secret@app.example/push", "https://app.example/push#x", "ftp://app.example/push",
      "https://app.example/a b",
      # a path that names another place than it looks like (RFC 3986, section 5.2.4)
      "https://app.example/ssf/../admin", "https://app.example/ssf/..", "https://app.example/ssf/./push",
      "https://app.example/ssf/.", "https://app.example/ssf/push/.", "https://app.example/ssf/%2e%2e/admin",
      "https://app.example/ssf/%2E./admin", "https://app.example/ssf\\admin", "https://app.example/ssf/..%5cadmin",
      "https://app.example/ssf/%5C..%5Cadmin"
    ].each do |endpoint|
      refusal = policy.call(endpoint, "receiver")

      refute_nil refusal, endpoint
      refute_includes refusal, "secret"
    end
  end

  def test_settings_refuse_what_no_transmitter_has
    refused = assert_raises(ArgumentError) { Settings.new("https://idp.example", delivery_methods: []) }

    assert_includes refused.message, "delivery method"
    refused = assert_raises(ArgumentError) { Settings.new("https://idp.example", default_subjects: "SOME") }

    assert_includes refused.message, "ALL or NONE"
    assert_raises(ArgumentError) { Settings.new("https://idp.example", events_supported: ["CaepSesionRevoked"]) }
    assert_raises(ArgumentError) { Settings.new("https://idp.example", max_set_size: 0) }
    assert_raises(ArgumentError) { Settings.new("https://idp.example", insecure_push_endpoint_urls: ["localhost"]) }
  end

  def test_push_endpoint_pattern_that_no_endpoint_fits_is_refused
    ["", "localhost:9001", "https://*.example/push", "https://app.example/push?x=1*", "https://app.example/a/../*",
     "https://user:pw@app.example/*", "https://app.example", "https://app.example/push#x"].each do |pattern|
      assert_raises(ArgumentError, pattern.inspect) { PushEndpointPolicy.validate_patterns([pattern]) }
    end
    PushEndpointPolicy.validate_patterns(%w[https://app.example/ssf/push https://app.example/ssf/* http://*])
  end

  # what is accepted

  def test_push_endpoint_with_tls_is_accepted_and_one_without_only_where_it_is_named
    assert_nil PushEndpointPolicy.standard.call("https://app.example/ssf/push?x=1", "receiver")
    development = PushEndpointPolicy.standard(["http://localhost:9001/*"])

    assert_nil development.call("http://localhost:9001/ssf/push", "receiver")
    refute_nil development.call("http://localhost:9002/ssf/push", "receiver")
    refute_nil development.call("http://localhost:9001.evil.example/ssf/push", "receiver")
    assert_nil PushEndpointPolicy.standard(["http://*"]).call("http://app.internal/push", "receiver")
  end

  def test_push_endpoint_fits_a_pattern_exactly_or_by_its_path
    exact = ["https://receiver.example/ssf/push"]

    assert PushEndpointPolicy.matches_pattern?(exact, "https://receiver.example/ssf/push")
    assert PushEndpointPolicy.matches_pattern?(exact, "https://RECEIVER.example:443/ssf/push")
    refute PushEndpointPolicy.matches_pattern?(exact, "https://receiver.example/ssf/push?x=1")
    refute PushEndpointPolicy.matches_pattern?(exact, "https://receiver.example/ssf/push/more")
    refute PushEndpointPolicy.matches_pattern?(exact, "https://receiver.example:8443/ssf/push")
    prefix = ["https://receiver.example/ssf/*"]

    assert PushEndpointPolicy.matches_pattern?(prefix, "https://receiver.example/ssf/push?tenant=1")
    refute PushEndpointPolicy.matches_pattern?(prefix, "https://receiver.example/other")
    refute PushEndpointPolicy.matches_pattern?(prefix, "https://receiver.example/ssf/../admin")
    refute PushEndpointPolicy.matches_pattern?(prefix, "https://receiver.example.evil.example/ssf/push")
    refute PushEndpointPolicy.matches_pattern?([], "https://receiver.example/ssf/push")
  end

  def test_issuer_on_a_loopback_address_may_be_http
    settings = Settings.new("http://localhost:9000")

    assert_equal "http://localhost:9000/.well-known/ssf-configuration", settings.metadata_url
    assert_equal "http://localhost:9000/jwks", settings.jwks_url
  end

  def test_metadata_of_an_issuer_without_a_path
    settings = Settings.new("https://idp.example/")

    assert_equal "https://idp.example", settings.issuer
    assert_equal "https://idp.example/.well-known/ssf-configuration", settings.metadata_url
    metadata = TransmitterMetadata.parse(settings.metadata.claims)

    assert_equal "https://idp.example", metadata.issuer
    assert_same SpecVersion::SSF_1_0, metadata.version
    assert_equal "https://idp.example/jwks", metadata.jwks_uri
    assert_equal "https://idp.example/streams", metadata.configuration_endpoint
    assert_equal "https://idp.example/status", metadata.status_endpoint
    # without the colon of the examples of the specification
    assert_equal "https://idp.example/subjects/add", metadata.add_subject_endpoint
    assert_equal "https://idp.example/subjects/remove", metadata.remove_subject_endpoint
    assert_equal "https://idp.example/verify", metadata.verification_endpoint
    assert_equal [PUSH_URI, POLL_URI], metadata.delivery_methods_supported
    assert_equal "ALL", metadata.default_subjects
    assert_equal [{ "spec_urn" => "urn:ietf:rfc:6750" }], metadata.authorization_schemes
  end

  def test_metadata_of_an_issuer_with_a_path_is_before_the_path
    # SSF 1.0, section 7.2
    settings = Settings.new("https://idp.example/tenants/t1", delivery_methods: [:poll])

    assert_equal "https://idp.example/.well-known/ssf-configuration/tenants/t1", settings.metadata_url
    assert_equal "https://idp.example/tenants/t1/streams", settings.configuration_url
    assert_equal "https://idp.example/tenants/t1/poll/s1", settings.poll_url("s1")
    assert_equal [POLL_URI], settings.metadata.delivery_methods_supported
  end

  def test_subject_endpoints_are_left_out_when_receivers_do_not_manage_subjects
    claims = Settings.new("https://idp.example", subject_management_enabled: false).metadata.claims

    refute claims.key?("add_subject_endpoint")
    refute claims.key?("remove_subject_endpoint")
  end

  def test_events_supported_are_resolved_and_the_audience_is_the_receiver_unless_said
    settings = Settings.new("https://idp.example", events_supported: %w[CaepSessionRevoked CaepSessionRevoked])

    assert_equal [EventTypes::CAEP_SESSION_REVOKED], settings.events_supported
    assert_equal ["receiver"], settings.audience_of("receiver")
    by_name = Settings.new("https://idp.example", audience: ->(name) { ["https://#{name}.example"] })

    assert_equal ["https://app.example"], by_name.audience_of("app")
    # the name of a family stands for its event types, and by default what a stream can deliver
    assert_equal EventTypes.of_family(EventFamily::RISC), Settings.new("https://idp.example",
                                                                       events_supported: ["risc"]).events_supported
    assert_equal EventTypes.deliverable, Settings.new("https://idp.example").events_supported
  end

  def test_url_in_a_message_of_the_transmitter_has_no_query
    # a receiver may have put a token into the URL of a request (RFC 6750, section 2.3)
    request = EndpointRequest.new(http_method: "GET", url: "https://idp.example/t1/streams?access_token=s3cr3t",
                                  headers: { "authorization" => "Bearer s3cr3t" }, body: "s3cr3t")

    refute_includes request.inspect, "s3cr3t"
    assert_includes request.inspect, "https://idp.example/t1/streams"
    assert_includes request.inspect, "authorization"
    ["https://receiver.example/push?token=s3cr3t*", "https://user:s3cr3t@receiver.example/push"].each do |pattern|
      refused = assert_raises(ArgumentError) { PushEndpointPolicy.validate_patterns([pattern]) }

      refute_includes refused.message, "s3cr3t"
    end
  end

  def test_subject_of_an_event_matches_what_a_receiver_registered_of_it
    alice = Subjects.iss_sub("https://idp.example", "alice")
    session = Subjects.opaque("s1")
    complex = Subjects.complex_subject(user: alice, session: session)
    matching = Transmitting.matching_subjects(complex)

    assert_includes matching, complex
    assert_includes matching, alice
    assert_includes matching, session
    assert_includes matching, { "format" => "complex", "user" => alice }
    assert_equal [alice], Transmitting.matching_subjects(alice)
    # the same subject whatever order its members were written in
    assert_equal Transmitting.subject_key({ "format" => "email", "email" => "a@b.example" }),
                 Transmitting.subject_key({ "email" => "a@b.example", "format" => "email" })
  end
end
