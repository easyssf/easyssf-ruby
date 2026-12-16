# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

class CaepTest < Minitest::Test
  Caep = EasySsf::Caep
  Event = EasySsf::Caep::Event
  Kind = EasySsf::Caep::Kind
  EventTypes = EasySsf::EventTypes

  def token(events)
    event_token = EasySsf::EventToken.from_claims(
      { "jti" => "1", "iss" => "https://t.example", "iat" => 1_700_000_000, "events" => events }
    )

    refute_nil event_token
    event_token
  end

  def test_every_caep_event_type_has_a_kind_and_an_alias
    Caep::KNOWN.each do |kind, event_type|
      assert_same kind, Kind.of(event_type)
      assert_equal event_type, kind.event_type
      event_alias = EventTypes.alias_of(event_type)

      refute_equal event_type, event_alias, "#{event_type} has no alias"
      assert_same kind, Kind.of(event_alias)
      assert_equal event_alias.delete_prefix("Caep"), kind.to_s
    end
    # nil where Python has ""
    assert_nil Kind::OTHER.event_type
    assert_equal "Other", Kind::OTHER.to_s
    assert_equal Kind.values.length - 1, Caep::KNOWN.length
  end

  def test_unknown_event_type_in_the_caep_namespace_is_other_and_anything_else_is_not_caep
    assert_same Kind::OTHER, Kind.of("https://schemas.openid.net/secevent/caep/event-type/future")
    ["RiscAccountDisabled", "https://events.acme.example/login"].each do |not_caep|
      assert_nil Kind.of(not_caep)
    end
  end

  def test_common_claims_of_section_2_are_typed_for_every_kind
    payload = {
      "event_timestamp" => 1_700_000_000,
      "initiating_entity" => "admin",
      "reason_admin" => { "en" => "Landspeed violation", "de" => "Zu schnell" },
      "reason_user" => { "en" => "You moved too fast" }
    }
    Caep::KNOWN.each do |kind, event_type|
      event = Event.of(event_type, payload)

      refute_nil event
      assert_same kind, event.kind
      assert_equal Time.at(1_700_000_000).utc, event.event_timestamp
      assert_predicate event.event_timestamp, :utc?
      assert_equal "admin", event.initiating_entity
      assert_equal "Zu schnell", event.reason_admin["de"]
      assert_equal "You moved too fast", event.reason_user["en"]
    end
  end

  def test_absent_common_claims_are_empty_and_milliseconds_are_tolerated
    event = Event.of("CaepSessionRevoked", nil)

    refute_nil event
    assert_nil event.event_timestamp
    assert_nil event.initiating_entity # nil where Python has ""
    assert_empty event.reason_admin
    assert_empty event.amr
    assert_nil event.claims
    millis = Event.of("CaepSessionRevoked", { "event_timestamp" => 1_700_000_000_123 })

    refute_nil millis
    assert_equal Time.at(1_700_000_000).utc, millis.event_timestamp
  end

  def test_plain_string_reason_is_kept_under_the_empty_language_tag
    event = Event.of("CaepSessionRevoked", { "reason_admin" => "Policy", "reason_user" => 42 })

    refute_nil event
    assert_equal "Policy", event.reason_admin[""]
    assert_equal "42", event.reason_user[""]
    assert_empty Caep.localized(nil)
    assert_equal(
      { "en" => "ok", "fr" => '{"a":[1,2],"b":1}' },
      Caep.localized({ "en" => "ok", "de" => nil, "fr" => { "b" => 1, "a" => [1, 2] } })
    )
  end

  def test_event_specific_claims
    claims = Event.of("CaepTokenClaimsChange", { "claims" => { "role" => "ro", "level" => 2 } })

    assert_equal({ "role" => "ro", "level" => 2 }, claims.claims)
    credential = Event.of(
      "CaepCredentialChange",
      {
        "credential_type" => "fido2-roaming",
        "change_type" => "create",
        "friendly_name" => "Yubikey",
        "x509_issuer" => "CN=CA",
        "x509_serial" => "1234",
        "fido2_aaguid" => "aaguid"
      }
    )

    assert_equal "fido2-roaming", credential.credential_type
    assert_equal "create", credential.change_type
    assert_equal "Yubikey", credential.friendly_name
    assert_equal "CN=CA", credential.x509_issuer
    assert_equal "1234", credential.x509_serial
    assert_equal "aaguid", credential.fido2_aaguid
    assurance = Event.of(
      "CaepAssuranceLevelChange",
      {
        "namespace" => "NIST-AAL",
        "current_level" => "nist-aal1",
        "previous_level" => "nist-aal2",
        "change_direction" => "decrease"
      }
    )

    assert_equal "NIST-AAL", assurance.namespace
    assert_equal "nist-aal1", assurance.current_level
    assert_equal "nist-aal2", assurance.previous_level
    assert_equal "decrease", assurance.change_direction
    device = Event.of(
      "CaepDeviceComplianceChange", { "current_status" => "not-compliant", "previous_status" => "compliant" }
    )

    assert_equal "not-compliant", device.current_status
    assert_equal "compliant", device.previous_status
    session = Event.of(
      "CaepSessionEstablished",
      { "fp_ua" => "abc", "acr" => "urn:acr", "amr" => ["pwd", "otp", 3], "ext_id" => "saml-1" }
    )

    assert_equal "abc", session.fp_ua
    assert_equal "urn:acr", session.acr
    assert_equal %w[pwd otp], session.amr
    assert_equal "saml-1", session.ext_id
    presented = Event.of("CaepSessionPresented", nil)

    assert_same Kind::SESSION_PRESENTED, presented.kind
    risk = Event.of(
      "CaepRiskLevelChange",
      {
        "principal" => "USER", "current_level" => "HIGH", "previous_level" => "LOW",
        "risk_reason" => "Credential stuffing"
      }
    )

    assert_equal "USER", risk.principal
    assert_equal "HIGH", risk.current_level
    assert_equal "LOW", risk.previous_level
    assert_equal "Credential stuffing", risk.risk_reason
  end

  def test_finds_all_caep_events_of_a_set_in_order_and_ignores_others
    set = token(
      {
        EventTypes::CAEP_SESSION_REVOKED => { "event_timestamp" => 1 },
        EventTypes::RISC_ACCOUNT_DISABLED => {},
        "https://schemas.openid.net/secevent/caep/event-type/future" => "not an object",
        EventTypes::CAEP_CREDENTIAL_CHANGE => { "change_type" => "revoke" }
      }
    )
    events = Event.in_token(set)

    assert_equal [Kind::CREDENTIAL_CHANGE, Kind::OTHER, Kind::SESSION_REVOKED], events.map(&:kind)
    assert_equal "revoke", events[0].change_type
    assert_empty events[1].payload
    assert_equal "https://schemas.openid.net/secevent/caep/event-type/future", events[1].event_type
    assert_empty Event.in_token(token({ EventTypes::RISC_ACCOUNT_DISABLED => {} }))
  end

  def test_of_resolves_aliases_and_rejects_other_event_types
    event = Event.of("CaepSessionRevoked", nil)

    assert_equal EventTypes::CAEP_SESSION_REVOKED, event.event_type
    assert_nil Event.of("RiscAccountDisabled", nil)
    assert_nil Event.of("https://events.acme.example/login", nil)
  end

  def test_payload_builder_makes_the_common_claims
    at = Time.at(1_700_000_000).utc
    builder = Caep.new_payload
                  .event_timestamp(at)
                  .initiating_entity("admin")
                  .reason_admin("en", "Policy")
                  .reason_admin("de", "Richtlinie")
                  .reason_user("en", "Please sign in again")
                  .claim("current_level", "high")
    payload = builder.build

    assert_equal(
      {
        "event_timestamp" => 1_700_000_000,
        "initiating_entity" => "admin",
        "reason_admin" => { "en" => "Policy", "de" => "Richtlinie" },
        "reason_user" => { "en" => "Please sign in again" },
        "current_level" => "high"
      },
      payload
    )
    event = Event.of(EventTypes::CAEP_ASSURANCE_LEVEL_CHANGE, payload)

    refute_nil event
    assert_equal at, event.event_timestamp
    assert_equal "admin", event.initiating_entity
    assert_equal "Richtlinie", event.reason_admin["de"]
    assert_equal "Please sign in again", event.reason_user["en"]
    assert_equal "high", event.current_level
    # build gives a copy: the builder may go on without touching the payload handed out
    builder.claim("current_level", nil).reason_admin("fr", "Politique")

    assert_equal "high", payload["current_level"]
    refute payload["reason_admin"].key?("fr")
    refute builder.build.key?("current_level")
  end
end
