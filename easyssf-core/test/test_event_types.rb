# frozen_string_literal: true

require "test_helper"
require "easy_ssf"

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

  EventFamily = EasySsf::EventFamily
  WISE = "https://schemas.openid.net/secevent/wise/event-type/"

  def test_event_type_is_of_the_family_whose_namespace_it_is_in
    assert_same EventFamily::CAEP, EventTypes.family_of("CaepSessionRevoked")
    assert_same EventFamily::RISC, EventTypes.family_of(EventTypes::RISC_ACCOUNT_DISABLED)
    assert_same EventFamily::SCIM, EventTypes.family_of("ScimProvDeactivate")
    assert_same EventFamily::SSF, EventTypes.family_of(EventTypes::SSF_STREAM_VERIFICATION)
    # a later event of a specification, before there is a constant for it
    assert_same EventFamily::CAEP, EventTypes.family_of("#{EventFamily::CAEP.namespace}something-new")
    assert EventTypes.caep_event?("#{EventFamily::CAEP.namespace}something-new")
    # and what is of no specification
    assert_nil EventTypes.family_of("https://vendor.example/events/thing")
    assert_nil EventTypes.family_of("NoSuchAlias")
    assert_same EventFamily::CAEP, EventFamily.named("CAEP")
    assert_same EventFamily::CAEP, EventFamily.named("caep")
    assert_same EventFamily::CAEP, EventFamily.named(:caep)
    assert_nil EventFamily.named("oidc")
  end

  def test_event_types_are_listed_by_family_in_the_order_of_their_specifications
    assert_equal [EventTypes::SSF_STREAM_VERIFICATION, EventTypes::SSF_STREAM_UPDATED],
                 EventTypes.of_family(EventFamily::SSF)
    caep = EventTypes.of_family(EventFamily::CAEP)

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, EventTypes::CAEP_TOKEN_CLAIMS_CHANGE], caep[0, 2]
    assert_equal 8, caep.length
    assert(caep.all? { |event_type| EventTypes.caep_event?(event_type) })
    risc = EventTypes.of_family(EventFamily::RISC)

    assert_includes risc, EventTypes::RISC_ACCOUNT_DISABLED
    assert(risc.all? { |event_type| EventTypes.risc_event?(event_type) })
    assert_includes EventTypes.of_family(EventFamily::SCIM), EventTypes::SCIM_PROV_DEACTIVATE
  end

  def test_what_a_stream_can_deliver_is_without_the_events_about_the_stream_and_without_aliases_of_the_application
    EventTypes.register_alias("VendorThingHappened", "https://vendor.example/events/thing-happened")
    everything = EventTypes.deliverable

    refute_includes everything, EventTypes::SSF_STREAM_VERIFICATION
    refute_includes everything, EventTypes::SSF_STREAM_UPDATED
    refute_includes everything, "https://vendor.example/events/thing-happened"
    # family by family
    assert_equal EventTypes.of_family(EventFamily::CAEP) + EventTypes.of_family(EventFamily::RISC) +
                 EventTypes.of_family(EventFamily::SCIM), everything
    # the alias is there to be named all the same
    assert_equal "https://vendor.example/events/thing-happened", EventTypes.resolve("VendorThingHappened")
  end

  def test_name_of_a_configuration_that_is_no_event_type_is_told_from_one
    ["CaepSessionRevokd", "not a uri", "", "  ", nil, 7].each do |name|
      assert_nil EventTypes.resolve_name(name), name.inspect
    end
  end

  def test_name_of_a_configuration_is_found_whatever_its_case_is
    assert_equal EventTypes::CAEP_SESSION_REVOKED, EventTypes.resolve_name("CaepSessionRevoked")
    # as an environment variable has it
    assert_equal EventTypes::CAEP_SESSION_REVOKED, EventTypes.resolve_name("caepsessionrevoked")
    assert_equal "https://vendor.example/events/other", EventTypes.resolve_name("https://vendor.example/events/other")
    assert_equal EventTypes::SCIM_PROV_DELETE, EventTypes.resolve_name("urn:ietf:params:scim:event:prov:delete")
    # two aliases that differ by their case only name two event types: neither
    EventTypes.register_alias("VendorCaseOne", "https://vendor.example/events/case-one")
    EventTypes.register_alias("vendorcaseone", "https://vendor.example/events/case-two")

    assert_nil EventTypes.resolve_name("VENDORCASEONE")
    assert_equal "https://vendor.example/events/case-one", EventTypes.resolve_name("VendorCaseOne")
  end

  def test_family_of_an_application_is_registered_and_found_like_the_ones_of_the_specifications
    # a profile that is still a draft has no constant: its namespace may change
    wise = EventFamily.register("wise", WISE)

    assert_equal "wise", wise.name
    assert_equal WISE, wise.namespace
    refute_predicate wise, :built_in?
    assert_predicate EventFamily::CAEP, :built_in?
    # once more is the same family
    assert_same wise, EventFamily.register("wise", WISE)
    assert_same wise, EventFamily.named("WISE")
    assert_nil EventFamily.named("no-such-family")
    assert_equal [EventFamily::SSF, EventFamily::CAEP, EventFamily::RISC, EventFamily::SCIM], EventFamily.values[0, 4]
    assert_includes EventFamily.values, wise
    assert_includes EventFamily.names, "caep"
    assert_includes EventFamily.names, "wise"
    assert_same wise, EventTypes.family_of("#{WISE}credential-revoked")
    # its event types are the ones the application has an alias for
    assert_empty EventTypes.of_family(wise)
    EventTypes.register_alias("WiseCredentialRevoked", "#{WISE}credential-revoked")

    assert_equal ["#{WISE}credential-revoked"], EventTypes.of_family(wise)
    # and none of what a stream delivers by default
    refute_includes EventTypes.deliverable, "#{WISE}credential-revoked"
    assert_same wise, EventTypes.check_family("wise", WISE)
    assert_nil EventTypes.check_family("not-yet", "urn:not-yet:")
    assert_nil EventFamily.named("not-yet"), "checked, not registered"
  end

  # The parametrized test of the Python suite, as one test over its cases.
  def test_family_that_would_take_the_name_or_the_namespace_of_another_is_refused
    EventFamily.register("vendor-one", "https://vendor-one.example/events/")
    [
      ["vendor-one", "https://elsewhere.example/events/"], # the name of another family
      ["vendor-two", "https://vendor-one.example/events/"], # the namespace of another
      ["caep", "https://vendor.example/caep/"], # of a specification
      ["mine", "https://schemas.openid.net/secevent/caep/event-type/"],
      ["open", "https://vendor.example/events"], # no namespace: it ends where an event type begins
      ["relative", "events/"],
      ["two words", "urn:x:"],
      ["", "urn:x:"],
      # a family is not named like a URI
      ["https://schemas.openid.net/secevent/caep/event-type/session-revoked", "urn:example:other:"],
      ["urn:x", "urn:example:x:"]
    ].each do |name, namespace|
      assert_raises(ArgumentError, "#{name.inspect} #{namespace.inspect}") { EventFamily.register(name, namespace) }
      assert_raises(ArgumentError, "#{name.inspect} #{namespace.inspect}") do
        EventTypes.check_family(name, namespace)
      end
    end
  end

  def test_event_type_is_of_the_family_with_the_longer_namespace
    outer = EventFamily.register("nested-outer", "https://nested.example/events/")
    inner = EventFamily.register("nested-inner", "https://nested.example/events/billing/")

    assert_same inner, EventFamily.of("https://nested.example/events/billing/paid")
    assert_same outer, EventFamily.of("https://nested.example/events/other")
  end

  def test_a_name_is_a_family_or_an_alias_and_never_both
    # where a configuration names a family or an event type, a family of the name of an event
    # type would take what is said of the event type
    refused = assert_raises(ArgumentError) { EventFamily.register("caepsessionrevoked", "urn:example:unrelated:") }

    assert_includes refused.message, "alias of an event type"
    assert_nil EventFamily.named("CaepSessionRevoked")
    EventTypes.register_alias("AcmeTaken", "https://taken.example/events/taken")
    assert_raises(ArgumentError) { EventFamily.register("ACMETAKEN", "https://taken.example/other/") }

    EventFamily.register("acme-first", "https://first.example/events/")
    refused = assert_raises(ArgumentError) do
      EventTypes.register_alias("Acme-First", "https://first.example/events/one")
    end

    assert_includes refused.message, "event family"
    refused = assert_raises(ArgumentError) { EventTypes.check_alias("caep", "https://first.example/events/two") }

    assert_includes refused.message, "event family"
    refute EventTypes.alias?("Acme-First")
  end

  def test_a_name_is_the_same_name_for_families_and_aliases_whatever_letters_it_has
    # the two are compared in one way, so that no name is a family for one and an alias for the
    # other: the sharp s folds to ss for both
    EventFamily.register("strasse", "urn:family:strasse:")

    assert_same EventFamily.named("strasse"), EventFamily.named("STRA\u00dfE")
    refused = assert_raises(ArgumentError) { EventTypes.register_alias("Stra\u00dfe", "urn:vendor:street-closed") }

    assert_includes refused.message, "event family"
    # and the other way round
    EventTypes.register_alias("Ma\u00dfe", "urn:vendor:measured")
    refused = assert_raises(ArgumentError) { EventFamily.register("MASSE", "urn:family:masse:") }

    assert_includes refused.message, "alias"
    assert_equal "urn:vendor:measured", EventTypes.resolve_name("masse")
  end

  def test_names_of_the_families_are_ones_they_are_found_by
    # lower case is not the same name for every letter: the dotted capital I
    dotted = EventFamily.register("D\u0130SK", "urn:family:disk:")
    names = EventFamily.names

    assert_includes names, "caep"
    assert_includes names, "ssf"
    assert_empty(names.select { |name| EventFamily.named(name).nil? })
    assert_same dotted, EventFamily.named("D\u0130SK")
  end

  def test_event_type_of_a_family_that_is_no_uri_is_refused_before_its_alias_is_registered
    family = EventFamily.register("bad-uri-demo", "https://events.example.org/bad-uri-demo/")
    refused = assert_raises(ArgumentError) { family.register_event_types("broken%zz") }

    assert_includes refused.message, "absolute URI"
    refute EventTypes.alias?("BadUriDemoBrokenZz")
    assert_equal "#{family.namespace}value%20changed", family.event_type("value%20changed")
  end

  def test_event_type_of_another_namespace_or_without_a_name_is_none_of_a_family
    family = EventFamily.register("fleet-refusals", "https://events.fleet-refusals.example/v1/")
    ["https://events.other.example/v1/vehicle-parked", "URN:other:thing"].each do |other|
      refused = assert_raises(ArgumentError) { family.register_event_types(other) }

      assert_includes refused.message, "fleet-refusals"
    end
    ["/", "with space", " ", ""].each do |name|
      assert_raises(ArgumentError, name.inspect) { family.register_event_types(name) }
    end

    assert_empty EventTypes.of_family(family)
  end

  def test_alias_of_a_family_event_type_that_is_taken_is_refused
    EventTypes.register_alias("TakenDemoThing", "urn:taken:elsewhere")
    family = EventFamily.register("taken-demo", "urn:taken-demo:")
    refused = assert_raises(ArgumentError) { family.register_event_types("thing") }

    assert_includes refused.message, "already mapped"
    # and one that is the name of a family
    EventFamily.register("TakenDemoOther", "urn:taken-demo-other:")
    refused = assert_raises(ArgumentError) { family.register_event_types("other") }

    assert_includes refused.message, "event family"
  end

  def test_family_that_names_no_event_types_stands_for_nothing_in_a_list
    EventFamily.register("listed-empty", "urn:example:listed-empty:")
    refused = assert_raises(ArgumentError) { EventTypes.resolve_all(["listed-empty"]) }

    assert_includes refused.message, "listed-empty"
  end

  def test_event_types_of_a_family_get_the_aliases_the_ones_of_the_specifications_have
    # as the built-in ones are named
    assert_equal "CaepSessionRevoked", EventFamily::CAEP.alias_of("session-revoked")
    assert_equal "ScimProvCreateFull", EventFamily::SCIM.alias_of("prov:create:full")
    assert_equal EventTypes::RISC_ACCOUNT_DISABLED, EventTypes.resolve(EventFamily::RISC.alias_of("account-disabled"))

    family = EventFamily.register("fleet-ops", "https://events.fleet.example/v1/")
                        .register_event_types("vehicle-parked", "vehicle:moved")

    assert_equal "https://events.fleet.example/v1/vehicle-parked", family.event_type("vehicle-parked")
    assert_equal "FleetOpsVehicleParked", family.alias_of("vehicle-parked")
    assert_equal "https://events.fleet.example/v1/vehicle-parked", EventTypes.resolve("FleetOpsVehicleParked")
    assert_equal "https://events.fleet.example/v1/vehicle:moved", EventTypes.resolve("FleetOpsVehicleMoved")
    assert_equal ["https://events.fleet.example/v1/vehicle-parked", "https://events.fleet.example/v1/vehicle:moved"],
                 EventTypes.of_family(family)
    # once more is the same, also with the separator in front and as the whole URI
    family.register_event_types("vehicle-parked", "/vehicle-parked", "https://events.fleet.example/v1/vehicle-parked")

    assert_equal "https://events.fleet.example/v1/vehicle-parked", family.event_type("/vehicle-parked")
    assert_equal "FleetOpsVehicleParked", family.alias_of("https://events.fleet.example/v1/vehicle-parked")
    assert_equal 2, EventTypes.of_family(family).length
    assert_equal %w[FleetOpsVehicleParked https://events.fleet.example/v1/vehicle-parked],
                 EventTypes.check_family_event_type("fleet-ops", family.namespace, "vehicle-parked")
  end

  def test_family_aliases_resolve_back_to_the_built_in_event_types
    # some have another alias than the convention makes: SsfStreamVerification
    assert_equal "SsfStreamVerification", EventFamily::SSF.alias_of("verification")
    EventFamily.values.select(&:built_in?).each do |family|
      EventTypes.of_family(family).each do |uri|
        assert_equal uri, EventTypes.resolve(family.alias_of(uri)), uri
      end
    end
  end

  def test_name_of_a_family_stands_for_its_event_types_where_several_are_listed
    family = EventFamily.register("listed", "urn:example:listed:").register_event_types("one", "two")

    assert_equal [EventTypes::CAEP_SESSION_REVOKED, "urn:example:listed:one", "urn:example:listed:two",
                  "urn:other:thing"],
                 EventTypes.resolve_all(["CaepSessionRevoked", "LISTED", "urn:other:thing", "ListedOne"])
    # a family of a specification is the event types easyssf has a constant for
    assert_equal EventTypes.of_family(EventFamily::CAEP), EventTypes.resolve_all(["caep"])
    assert_equal "listed", family.name
  end

  def test_alias_is_registered_for_an_absolute_uri_only
    # RFC 8417, section 2.2: an event type is a URI; a text with a colon and a blank is none
    ["not a uri: at all", "urn:with blank", "no-colon", "broken:%zz", " urn:x", ""].each do |uri|
      refused = assert_raises(ArgumentError, uri.inspect) { EventTypes.register_alias("AliasForNoUri", uri) }

      assert_includes refused.message, "absolute URI"
      refused = assert_raises(ArgumentError, uri.inspect) { EventTypes.check_alias("AliasForNoUri", uri) }

      assert_includes refused.message, "absolute URI"
    end

    refute EventTypes.alias?("AliasForNoUri")
  end

  def test_name_that_is_no_event_type_is_refused_where_event_types_are_listed
    ["CaepSesionRevoked", "some words", "x y:z", ""].each do |name|
      refused = assert_raises(ArgumentError, name.inspect) { EventTypes.resolve_all(["CaepSessionRevoked", name]) }

      assert_includes refused.message, "is no event type"
    end
    EventTypes.register_alias("ListedInAnyCase", "urn:example:listed-in-any-case")

    assert_equal ["urn:example:listed-in-any-case", EventTypes::CAEP_SESSION_REVOKED, "urn:any:uri"],
                 EventTypes.resolve_all(%w[listedinanycase CAEPSESSIONREVOKED urn:any:uri])
  end

  def test_adding_a_language_keeps_the_reasons_of_the_caller_unchanged
    original = { "en" => "Hello" }
    event = EasySsf::GenericEvent.builder("urn:example:localized")
                                 .members({ "reason_user" => original, "reason_admin" => { "en" => "Done" } })
                                 .reason_user("fr", "Bonjour").reason_admin("fr", "Fini").build

    assert_equal({ "en" => "Hello" }, original)
    assert_equal({ "en" => "Hello", "fr" => "Bonjour" }, event.payload["reason_user"])
    assert_equal({ "en" => "Done", "fr" => "Fini" }, event.payload["reason_admin"])
    # the builder of the CAEP payload as well
    payload = EasySsf::Caep.new_payload.claim("reason_user", original).reason_user("de", "Hallo").build

    assert_equal({ "en" => "Hello" }, original)
    assert_equal({ "en" => "Hello", "de" => "Hallo" }, payload["reason_user"])
  end

  def test_event_without_a_model_is_built_member_by_member
    assert_raises(ArgumentError) { EasySsf::GenericEvent.builder(" ") }
    assert_raises(ArgumentError) { EasySsf::GenericEvent.builder("urn:example:built").member(" ", 1) }
    assert_raises(ArgumentError) { EasySsf::GenericEvent.builder("urn:example:built").reason_admin("", "Because") }
    event = EasySsf::GenericEvent.builder("urn:example:built:thing-happened")
                                 .event_timestamp(Time.at(1_700_000_000.999).utc)
                                 .initiating_entity(EasySsf::InitiatingEntity::POLICY)
                                 .reason_admin("en", "Because").reason_admin("de", "Darum").reason_user("en", "Sorry")
                                 .member("credential_type", "wit").member("gone", "x").member("gone", nil)
                                 .members({ "severity" => "high" }).build

    assert_equal "urn:example:built:thing-happened", event.event_type
    assert_equal(
      { "event_timestamp" => 1_700_000_000, "initiating_entity" => "policy",
        "reason_admin" => { "en" => "Because", "de" => "Darum" }, "reason_user" => { "en" => "Sorry" },
        "credential_type" => "wit", "severity" => "high" }, event.payload
    )
    assert_same EasySsf::InitiatingEntity::POLICY, event.initiator
    # by an alias as well
    EventTypes.register_alias("BuiltThingHappened", "urn:example:built:thing-happened")

    assert_equal "urn:example:built:thing-happened",
                 EasySsf::GenericEvent.builder("BuiltThingHappened").build.event_type
  end

  # not in the Python suite: EventToken.parse names the claim that is missing
  def test_set_is_read_from_its_claims_or_refused_with_the_claim_that_is_missing
    claims = { "iss" => "https://t.example", "jti" => "1", "iat" => 1, "aud" => "a", "events" => { "urn:x" => {} } }

    assert_equal ["a"], EasySsf::EventToken.parse(claims).audience
    %w[iss jti iat events].each do |name|
      refused = assert_raises(ArgumentError) { EasySsf::EventToken.parse(claims.except(name)) }

      assert_includes refused.message, name
    end
    assert_raises(ArgumentError) { EasySsf::EventToken.parse(claims.merge("events" => {})) }
  end
end
