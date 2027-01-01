# frozen_string_literal: true

require "test_helper"
require "easy_ssf"

# +SsfSettingsTests+ of the Java library, +tests/test_settings.py+ of the Python port. Which
# setting an entry is of is a String here (Settings::EVENT_FAMILY), where Python has an
# enumeration.
class SettingsTest < Minitest::Test
  include EasySsf

  def test_registers_families_and_aliases_and_applying_twice_is_applying_once
    settings = Settings.new(
      event_families: { "settings-acme" => "https://settings.acme.example/events/" },
      event_aliases: { "SettingsAcmeLogin" => "https://settings.acme.example/events/login" }
    )

    assert_empty settings.check
    settings.apply
    settings.apply
    family = EventFamily.named("settings-acme")

    refute_nil family
    assert_same family, EventTypes.family_of("SettingsAcmeLogin")
    assert_equal "https://settings.acme.example/events/login", EventTypes.resolve("SettingsAcmeLogin")
    assert_empty settings.check, "what is registered with the same value is left as it is"
  end

  def test_names_the_family_that_is_refused
    settings = Settings.new(event_families: { "settings-mine" => EventFamily::CAEP.namespace })
    refused = assert_raises(SettingsError) { settings.apply }

    assert_includes refused.message, "CAEP"
    assert_equal Settings::EVENT_FAMILY, refused.setting
    assert_equal "settings-mine", refused.name
    assert_equal EventFamily::CAEP.namespace, refused.value
    assert_nil EventFamily.named("settings-mine")
    checked = settings.check

    assert_equal 1, checked.length
    assert_equal [Settings::EVENT_FAMILY, "settings-mine"], [checked.first.setting, checked.first.name]
  end

  def test_names_the_alias_that_is_refused
    settings = Settings.new(event_aliases: { "CaepSessionRevoked" => "https://settings.acme.example/events/other" })
    refused = assert_raises(SettingsError) { settings.apply }

    assert_equal Settings::EVENT_ALIAS, refused.setting
    assert_equal "CaepSessionRevoked", refused.name
    assert_equal "https://settings.acme.example/events/other", refused.value
  end

  def test_refuses_an_alias_with_the_name_of_a_family_of_the_same_settings
    # families first: an alias with the name of a family is refused, whatever the order they
    # were given in
    settings = Settings.new(
      event_aliases: { "settings-clash" => "https://settings.clash.example/events/one" },
      event_families: { "Settings-Clash" => "https://settings.clash.example/events/" }
    )
    checked = settings.check

    assert_equal 1, checked.length
    assert_equal [Settings::EVENT_ALIAS, "settings-clash"], [checked.first.setting, checked.first.name]
    assert_nil EventFamily.named("settings-clash"), "checked, not registered"
    refused = assert_raises(SettingsError) { settings.apply }

    assert_equal Settings::EVENT_ALIAS, refused.setting
  end

  def test_is_immutable
    settings = Settings.new(event_families: { "a" => "urn:a:" })

    assert_predicate settings, :frozen?
    assert_raises(FrozenError) { settings.event_families["b"] = "urn:b:" }
    assert_empty settings.event_aliases
    assert_equal Settings.new(event_families: { "a" => "urn:a:" }), settings
  end

  def test_event_type_of_a_family_that_is_refused_is_reported_with_the_family
    settings = Settings.new(
      event_families: {
        "settings-broken" => EventFamilySettings.new(namespace: "urn:settings:broken:",
                                                     event_types: ["fine", "bro ken", "fine-too"]),
        "settings-twice" => EventFamilySettings.new(namespace: "urn:settings:twice:", event_types: %w[a-b a:b])
      },
      event_aliases: { "SettingsBrokenFine" => "urn:settings:other" }
    )

    assert_equal([
                   [Settings::EVENT_FAMILY, "settings-broken", "bro ken"],
                   [Settings::EVENT_FAMILY, "settings-twice", "a:b"],
                   [Settings::EVENT_ALIAS, "SettingsBrokenFine", "urn:settings:other"]
                 ], settings.check.map { |error| [error.setting, error.name, error.value] })
    assert_nil EventFamily.named("settings-broken")
    broken = Settings.new(event_families: {
                            "settings-broken" => EventFamilySettings.new(namespace: "urn:settings:broken:",
                                                                         event_types: ["bro ken"])
                          })
    refused = assert_raises(SettingsError) { broken.apply }

    assert_equal ["settings-broken", "bro ken"], [refused.name, refused.value]
  end

  def test_family_is_registered_with_its_event_types_and_their_aliases
    settings = Settings.new(
      event_families: {
        "settings-fleet" => EventFamilySettings.new(namespace: "urn:settings:fleet:", event_types: %w[parked moved]),
        "settings-plain" => "urn:settings:plain:"
      }
    )

    assert_equal %w[parked moved], settings.event_families["settings-fleet"].event_types
    assert_equal EventFamilySettings.new(namespace: "urn:settings:plain:"), settings.event_families["settings-plain"]
    assert_empty settings.check
    settings.apply
    settings.apply

    assert_equal "urn:settings:fleet:parked", EventTypes.resolve("SettingsFleetParked")
    assert_equal ["urn:settings:fleet:moved", "urn:settings:fleet:parked"], EventTypes.resolve_all(["settings-fleet"])
  end
end
