# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

class EventTypesTest < Minitest::Test
  EventTypes = EasySsf::EventTypes

  def test_resolves_built_in_aliases_and_passes_uris_through
    assert_equal EventTypes::CAEP_SESSION_REVOKED, EventTypes.resolve("CaepSessionRevoked")
    assert_equal EventTypes::CAEP_SESSION_REVOKED, EventTypes.resolve(EventTypes::CAEP_SESSION_REVOKED)
    assert_equal "https://events.acme.example/login", EventTypes.resolve("https://events.acme.example/login")
    assert_equal "RiscAccountDisabled", EventTypes.alias_of(EventTypes::RISC_ACCOUNT_DISABLED)
    assert_equal "https://events.acme.example/unaliased", EventTypes.alias_of("https://events.acme.example/unaliased")
    assert EventTypes.alias?("CaepCredentialChange")
    refute EventTypes.alias?("Nope")
    assert EventTypes.caep_event?("CaepSessionRevoked")
    assert EventTypes.caep_event?("https://schemas.openid.net/secevent/caep/event-type/future")
    refute EventTypes.caep_event?("RiscAccountDisabled")
    assert EventTypes.risc_event?(EventTypes::RISC_SESSIONS_REVOKED)
    assert EventTypes.ssf_event?("SsfStreamVerification")
  end

  def test_scim_event_types_are_urns_with_aliases
    assert_equal "urn:ietf:params:scim:event:prov:create:full", EventTypes.resolve("ScimProvCreateFull")
    assert_equal "ScimProvDeactivate", EventTypes.alias_of(EventTypes::SCIM_PROV_DEACTIVATE)
    assert EventTypes.scim_event?("ScimFeedAdd")
    assert_equal(12, EventTypes.aliases.count { |name, _| name.start_with?("Scim") })
  end

  def test_registered_alias_resolves_like_a_built_in_one
    EventTypes.register_alias("AcmeLoginTest", "https://events.acme.example/login")

    assert_equal "https://events.acme.example/login", EventTypes.resolve("AcmeLoginTest")
    assert_equal "AcmeLoginTest", EventTypes.alias_of("https://events.acme.example/login")
    # registering the same mapping again does nothing
    EventTypes.register_alias("AcmeLoginTest", "https://events.acme.example/login")
    EventTypes.check_alias("AcmeLoginTest", "https://events.acme.example/login")
  end

  def test_alias_cannot_be_mapped_to_another_uri
    error = assert_raises(ArgumentError) do
      EventTypes.register_alias("CaepSessionRevoked", "https://events.acme.example/other")
    end

    assert_match(/already mapped/, error.message)
    EventTypes.register_alias("AcmeOnce", "https://events.acme.example/once")
    error = assert_raises(ArgumentError) do
      EventTypes.register_alias("AcmeOnce", "https://events.acme.example/twice")
    end

    assert_match(/already mapped/, error.message)
    error = assert_raises(ArgumentError) { EventTypes.check_alias("AcmeOnce", "https://events.acme.example/twice") }

    assert_match(/already mapped/, error.message)
    assert_equal "https://events.acme.example/once", EventTypes.resolve("AcmeOnce")
  end

  def test_uri_may_have_several_aliases_and_keeps_the_first_for_display
    EventTypes.register_alias("AcmeFirst", "https://events.acme.example/several")
    EventTypes.register_alias("AcmeSecond", "https://events.acme.example/several")

    assert_equal "https://events.acme.example/several", EventTypes.resolve("AcmeSecond")
    assert_equal "AcmeFirst", EventTypes.alias_of("https://events.acme.example/several")
  end

  # The parametrized test of the Python suite, as one test over its cases.
  def test_rejects_malformed_aliases_and_uris
    [
      ["", "https://x.example/e"],
      ["has:colon", "https://x.example/e"],
      ["has/slash", "https://x.example/e"],
      [" padded", "https://x.example/e"],
      %w[Ok not-a-uri],
      ["Ok", ""]
    ].each do |name, uri|
      assert_raises(ArgumentError, "#{name.inspect} => #{uri.inspect}") { EventTypes.register_alias(name, uri) }
      refute EventTypes.alias?("Ok")
    end
  end

  # In Ruby the module that holds the constants holds the functions too.
  def test_the_module_is_reachable_from_the_package
    assert_equal EventTypes::SSF_STREAM_UPDATED, EasySsf::EventTypes.resolve("SsfStreamUpdated")
  end
end
