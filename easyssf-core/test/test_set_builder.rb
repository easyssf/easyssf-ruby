# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

class SetBuilderTest < Minitest::Test
  EventTypes = EasySsf::EventTypes
  Subjects = EasySsf::Subjects

  def test_builds_set_with_the_required_claims_and_one_event
    issued_at = Time.at(1_700_000_000).utc
    claims = EasySsf.new_set("https://idp.example")
                    .jti("set-1")
                    .issued_at(issued_at)
                    .audience("https://app.example")
                    .subject(Subjects.email("alice@example.com"))
                    .txn("txn-1")
                    .event("CaepSessionRevoked", { "event_timestamp" => 1_700_000_000 })
                    .claims
    token = EasySsf::EventToken.from_claims(claims)

    refute_nil token
    assert_equal "set-1", token.jti
    assert_equal "https://idp.example", token.issuer
    assert_equal 1_700_000_000, token.issued_at_seconds
    assert_equal "txn-1", token.txn
    assert_equal ["https://app.example"], token.audience
    assert_kind_of String, claims["aud"], "one audience is a string"
    assert token.events.key?(EventTypes::CAEP_SESSION_REVOKED), "alias resolved"
    assert_equal "alice@example.com", EasySsf::Subject.from_claims(token.subject_id).email
  end

  def test_several_audiences_are_an_array_and_the_jti_is_random
    first = EasySsf.new_set("https://idp.example").audience("a", "b").event(EventTypes::RISC_ACCOUNT_DISABLED).claims
    second = EasySsf.new_set("https://idp.example").event(EventTypes::RISC_ACCOUNT_DISABLED, nil).claims

    assert_equal %w[a b], first["aud"]
    refute_equal first["jti"], second["jti"]
    assert_equal 32, first["jti"].length
    assert_empty first["events"][EventTypes::RISC_ACCOUNT_DISABLED], "a nil payload becomes an empty object"
  end

  def test_refuses_set_without_event_or_issuer
    error = assert_raises(ArgumentError) { EasySsf.new_set("https://idp.example").claims }

    assert_match(/no event/, error.message)
    error = assert_raises(ArgumentError) { EasySsf.new_set("").event("CaepSessionRevoked").claims }

    assert_match(/lacks/, error.message)
    error = assert_raises(ArgumentError) { EasySsf.new_set("https://idp.example").event("").claims }

    assert_match(/empty/, error.message)
  end

  def test_claims_of_the_builder_are_a_copy
    builder = EasySsf.new_set("https://idp.example").event("CaepSessionRevoked")
    claims = builder.claims
    claims["iss"] = "changed"
    claims["events"]["x"] = {}

    assert_equal "https://idp.example", builder.claims["iss"]
    refute builder.claims["events"].key?("x")
  end

  def test_removes_claims_set_to_nothing
    builder = EasySsf.new_set("i").event("CaepSessionRevoked").audience("a").subject(Subjects.email("a@b"))
                     .txn("t").claim("x", 1)
    claims = builder.audience.subject(nil).txn("").claim("x", nil).claims

    %w[aud sub_id txn x].each { |name| refute claims.key?(name), name }
  end
end
