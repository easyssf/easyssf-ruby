# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

class RiscTest < Minitest::Test
  Risc = EasySsf::Risc
  Event = EasySsf::Risc::Event
  Kind = EasySsf::Risc::Kind
  EventTypes = EasySsf::EventTypes

  def token(events)
    event_token = EasySsf::EventToken.from_claims(
      { "jti" => "1", "iss" => "https://t.example", "iat" => 1_700_000_000, "events" => events }
    )

    refute_nil event_token
    event_token
  end

  def test_every_risc_event_type_has_a_kind_and_an_alias
    Risc::KNOWN.each do |kind, event_type|
      assert_same kind, Kind.of(event_type)
      assert_equal event_type, kind.event_type
      event_alias = EventTypes.alias_of(event_type)

      refute_equal event_type, event_alias, "#{event_type} has no alias"
      assert_same kind, Kind.of(event_alias)
      assert_equal event_alias.delete_prefix("Risc"), kind.to_s
    end
    # nil where Python has ""
    assert_nil Kind::OTHER.event_type
    assert_equal "Other", Kind::OTHER.to_s
    assert_equal Kind.values.length - 1, Risc::KNOWN.length
  end

  def test_unknown_event_type_in_the_risc_namespace_is_other_and_anything_else_is_not_risc
    assert_same Kind::OTHER, Kind.of("https://schemas.openid.net/secevent/risc/event-type/future")
    assert_nil Kind.of("CaepSessionRevoked")
  end

  def test_opt_in_and_opt_out_events_report_the_participation
    [Kind::OPT_IN, Kind::OPT_OUT_INITIATED, Kind::OPT_OUT_CANCELLED, Kind::OPT_OUT_EFFECTIVE].each do |kind|
      assert_predicate kind, :opt_out_state?
    end
    refute_predicate Kind::ACCOUNT_DISABLED, :opt_out_state?
    refute_predicate Kind::OTHER, :opt_out_state?
  end

  # nil where Python has "" for an absent attribute
  def test_attributes
    disabled = Event.of("RiscAccountDisabled", { "reason" => "hijacking" })

    assert_equal "hijacking", disabled.reason
    no_reason = Event.of("RiscAccountDisabled", nil)

    refute_nil no_reason
    assert_nil no_reason.reason
    changed = Event.of("RiscIdentifierChanged", { "new-value" => "new@example.com" })

    assert_equal "new@example.com", changed.new_value
    compromise = Event.of(
      "RiscCredentialCompromise",
      {
        "credential_type" => "password",
        "event_timestamp" => 1_700_000_000,
        "reason_admin" => { "en" => "leak" },
        "reason_user" => "Change it"
      }
    )

    refute_nil compromise
    assert_equal "password", compromise.credential_type
    assert_equal Time.at(1_700_000_000).utc, compromise.event_timestamp
    assert_equal '{"en":"leak"}', compromise.reason_admin
    assert_equal "Change it", compromise.reason_user
    purged = Event.of("RiscAccountPurged", nil)

    refute_nil purged
    assert_empty purged.payload
    assert_nil purged.reason
    assert_nil purged.event_timestamp
    assert_nil purged.reason_admin
  end

  def test_finds_all_risc_events_of_a_set_in_order_and_ignores_others
    events = Event.in_token(
      token(
        {
          EventTypes::CAEP_SESSION_REVOKED => {},
          EventTypes::RISC_ACCOUNT_DISABLED => { "reason" => "hijacking" },
          EventTypes::RISC_SESSIONS_REVOKED => {}
        }
      )
    )

    assert_equal [Kind::ACCOUNT_DISABLED, Kind::SESSIONS_REVOKED], events.map(&:kind)
    assert_equal "hijacking", events[0].reason
    enabled = Event.of("RiscAccountEnabled", nil)

    assert_equal EventTypes::RISC_ACCOUNT_ENABLED, enabled.event_type
    assert_nil Event.of("CaepSessionRevoked", nil)
  end
end
