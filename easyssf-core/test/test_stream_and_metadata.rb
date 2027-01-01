# frozen_string_literal: true

require "test_helper"
require "easy_ssf"

# nil where Python has "" for an absent string, throughout.
class StreamAndMetadataTest < Minitest::Test
  DeliveryMethod = EasySsf::DeliveryMethod
  EventTypes = EasySsf::EventTypes
  StreamConfiguration = EasySsf::StreamConfiguration
  StreamRequest = EasySsf::StreamRequest
  TransmitterMetadata = EasySsf::TransmitterMetadata

  def test_delivery_methods_have_uris_and_names
    assert_equal EasySsf::PUSH_URI, DeliveryMethod::PUSH.uri
    assert_equal EasySsf::POLL_URI, DeliveryMethod::POLL.uri
    assert_equal "push", DeliveryMethod::PUSH.to_s
    assert_same DeliveryMethod::POLL, DeliveryMethod.from_uri(EasySsf::POLL_URI)
    assert_nil DeliveryMethod.from_uri("urn:other")
    assert_same DeliveryMethod::POLL, DeliveryMethod.from_name(" Poll ")
    assert_nil DeliveryMethod.from_name("sms")
  end

  def test_push_stream_carries_endpoint_header_and_resolved_events
    stream = StreamRequest.push(
      "https://app.example/ssf/push",
      authorization_header: "Bearer s3cret", events_requested: ["CaepSessionRevoked"], description: "the app"
    )

    assert_predicate stream.delivery, :push?
    assert_equal EasySsf::PUSH_URI, stream.delivery.method
    assert_equal "https://app.example/ssf/push", stream.delivery.endpoint_url
    assert_equal "Bearer s3cret", stream.claims["delivery"]["authorization_header"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream.events_requested
    assert_equal "the app", stream.description
    refute_includes stream.inspect, "s3cret"
  end

  def test_poll_stream_has_no_endpoint_and_no_header
    stream = StreamRequest.poll(events_requested: [EventTypes::RISC_ACCOUNT_DISABLED])

    assert_predicate stream.delivery, :poll?
    assert_equal EasySsf::POLL_URI, stream.delivery.method
    assert_nil stream.delivery.endpoint_url
    refute stream.claims["delivery"].key?("authorization_header")
    refute stream.claims.key?("description")
  end

  def test_transmitter_metadata_is_written_in_the_order_of_the_specification
    metadata = TransmitterMetadata.of(
      "https://transmitter.example/t1",
      jwks_uri: "https://transmitter.example/t1/jwks",
      delivery_methods_supported: [DeliveryMethod::PUSH, :poll],
      configuration_endpoint: "https://transmitter.example/t1/streams",
      status_endpoint: "https://transmitter.example/t1/status",
      add_subject_endpoint: "https://transmitter.example/t1/subjects/add",
      authorization_schemes: ["urn:ietf:rfc:6749"], default_subjects: "NONE",
      claims: { "https://vendor.example/region" => "eu", "left_out" => nil }
    )

    assert_equal %w[spec_version issuer jwks_uri delivery_methods_supported configuration_endpoint status_endpoint
                    add_subject_endpoint authorization_schemes default_subjects https://vendor.example/region],
                 metadata.claims.keys
    assert_equal "https://transmitter.example/t1", metadata.issuer
    refute_nil metadata.jwks_uri
    assert_same EasySsf::SpecVersion::SSF_1_0, metadata.version
    assert_equal [EasySsf::PUSH_URI, EasySsf::POLL_URI], metadata.delivery_methods_supported
    assert_equal [{ "spec_urn" => "urn:ietf:rfc:6749" }], metadata.authorization_schemes
    assert_nil metadata.remove_subject_endpoint
    assert_nil metadata.verification_endpoint
    # what was written is read back
    assert_equal metadata.claims, TransmitterMetadata.parse(metadata.claims).claims
    assert_includes assert_raises(ArgumentError) { TransmitterMetadata.of(" ") }.message, "issuer"
    refute TransmitterMetadata.of("https://t.example", spec_version: nil).claims.key?("spec_version")
    assert_raises(ArgumentError) { TransmitterMetadata.of("https://t.example", no_such_endpoint: "x") }
  end

  def test_transmitter_metadata_without_an_issuer_is_refused_or_left_out
    refused = assert_raises(ArgumentError) do
      TransmitterMetadata.parse({ "jwks_uri" => "https://transmitter.example/jwks" })
    end

    assert_includes refused.message, "issuer must be a string"
    assert_raises(ArgumentError) { TransmitterMetadata.parse({ "issuer" => ["https://transmitter.example"] }) }
    assert_nil TransmitterMetadata.from_claims({ "issuer" => 1 })
    assert_nil TransmitterMetadata.from_claims(nil)
    read = TransmitterMetadata.from_claims({ "issuer" => "https://transmitter.example", "jwks_uri" => 7 })

    assert_nil read.jwks_uri
  end

  def test_stream_configuration_reads_what_the_transmitter_returns
    stream = StreamConfiguration.new(
      {
        "stream_id" => "s-1",
        "iss" => "https://idp.example",
        "aud" => "https://app.example",
        "events_supported" => %w[a b],
        "events_requested" => ["a"],
        "events_delivered" => ["a", 1],
        "delivery" => { "method" => EasySsf::POLL_URI, "endpoint_url" => "https://idp.example/poll" }
      }
    )

    assert_equal "s-1", stream.stream_id
    assert_equal "https://idp.example", stream.issuer
    assert_equal ["https://app.example"], stream.audience
    assert_equal %w[a b], stream.events_supported
    assert_equal ["a"], stream.events_delivered
    assert_equal "https://idp.example/poll", stream.delivery_endpoint_url
    assert_empty StreamConfiguration.new.claims
    assert_nil EasySsf::StreamStatus.new(stream_id: "s-1", status: EasySsf::StreamStatusValue::PAUSED).reason
  end

  def test_transmitter_metadata_reads_the_well_known_document
    metadata = TransmitterMetadata.new(
      "https://idp.example",
      "https://idp.example/jwks",
      {
        "spec_version" => "1_0",
        "delivery_methods_supported" => [EasySsf::PUSH_URI],
        "critical_subject_members" => ["user"],
        "authorization_schemes" => [{ "spec_urn" => "urn:ietf:rfc:6749" }, "junk"],
        "default_subjects" => "ALL",
        "configuration_endpoint" => "https://idp.example/ssf/stream",
        "status_endpoint" => "https://idp.example/ssf/status",
        "add_subject_endpoint" => "https://idp.example/ssf/add",
        "remove_subject_endpoint" => "https://idp.example/ssf/remove",
        "verification_endpoint" => "https://idp.example/ssf/verify"
      }
    )

    assert_equal "https://idp.example", metadata.issuer
    assert_equal "https://idp.example/jwks", metadata.jwks_uri
    assert_equal "1_0", metadata.spec_version
    assert_equal EasySsf::SPEC_VERSION_1_0, metadata.spec_version
    assert metadata.supports_delivery_method?(DeliveryMethod::PUSH)
    refute metadata.supports_delivery_method?(DeliveryMethod::POLL)
    assert metadata.supports_delivery_method?(:push)
    assert_equal ["user"], metadata.critical_subject_members
    assert_equal [{ "spec_urn" => "urn:ietf:rfc:6749" }], metadata.authorization_schemes
    assert_equal "ALL", metadata.default_subjects
    assert_equal "https://idp.example/ssf/stream", metadata.configuration_endpoint
    assert_equal "https://idp.example/ssf/status", metadata.status_endpoint
    assert_equal "https://idp.example/ssf/add", metadata.add_subject_endpoint
    assert_equal "https://idp.example/ssf/remove", metadata.remove_subject_endpoint
    assert_equal "https://idp.example/ssf/verify", metadata.verification_endpoint
  end

  def test_transmitter_metadata_without_statements_supports_everything
    metadata = TransmitterMetadata.new("https://idp.example", nil)

    assert_nil metadata.jwks_uri
    assert metadata.supports_delivery_method?(DeliveryMethod::POLL)
    assert_nil metadata.configuration_endpoint
    assert_empty metadata.authorization_schemes
    assert_nil TransmitterMetadata.new("i", "").jwks_uri
  end
end
