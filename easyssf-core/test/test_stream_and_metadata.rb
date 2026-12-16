# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

# nil where Python has "" for an absent string, throughout.
class StreamAndMetadataTest < Minitest::Test
  DeliveryMethod = EasySsf::DeliveryMethod
  EventTypes = EasySsf::EventTypes
  StreamConfiguration = EasySsf::StreamConfiguration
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
    stream = StreamConfiguration.push(
      "https://app.example/ssf/push",
      authorization_header: "Bearer s3cret", events_requested: ["CaepSessionRevoked"], description: "the app"
    )

    assert_equal EasySsf::PUSH_URI, stream.delivery_method_uri
    assert_equal "https://app.example/ssf/push", stream.delivery_endpoint_url
    assert_equal "Bearer s3cret", stream.claims["delivery"]["authorization_header"]
    assert_equal [EventTypes::CAEP_SESSION_REVOKED], stream.events_requested
    assert_equal "the app", stream.description
    assert_nil stream.stream_id
    assert_empty stream.audience
  end

  def test_poll_stream_has_no_endpoint_and_no_header
    stream = StreamConfiguration.poll(events_requested: [EventTypes::RISC_ACCOUNT_DISABLED])

    assert_equal EasySsf::POLL_URI, stream.delivery_method_uri
    assert_nil stream.delivery_endpoint_url
    refute stream.claims["delivery"].key?("authorization_header")
    refute stream.claims.key?("description")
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
