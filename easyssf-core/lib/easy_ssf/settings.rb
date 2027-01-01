# frozen_string_literal: true

module EasySsf
  # What an application settles once for all of easyssf in it, for its receiver and its
  # transmitter alike: so far the event types of its own, the families and the aliases. They are
  # kept once for a process, so what a receiver registers is there for a transmitter in the same
  # application as well.
  #
  # An integration reads these settings from its configuration and applies them (apply) before
  # anything resolves an event type. Applying them twice, by the receiver and by the transmitter
  # of one application for instance, is the same as applying them once.
  class Settings
    # The setting of a family of event types, see EventFamily.register; the key it has in a
    # configuration. What the Python port has the enumeration +Setting+ for.
    EVENT_FAMILY = "event-families"
    # The setting of an alias of an event type, see EventTypes.register_alias.
    EVENT_ALIAS = "event-aliases"

    # The families of event types of the application by their name, each an EventFamilySettings.
    attr_reader :event_families
    # The aliases of event types of the application: their URIs by the alias.
    attr_reader :event_aliases

    # +event_families+ are the families by their name; a family may be given by its namespace
    # alone, as a String, and is kept as EventFamilySettings. +event_aliases+ are the event type
    # URIs by their alias.
    def initialize(event_families: nil, event_aliases: nil)
      @event_families = (event_families || {}).to_h do |name, family|
        [name.to_s, family.is_a?(EventFamilySettings) ? family : EventFamilySettings.new(namespace: family)]
      end.freeze
      @event_aliases = (event_aliases || {}).to_h { |name, uri| [name.to_s, uri] }.freeze
      freeze
    end

    # What apply would refuse, as far as that can be told without registering anything: every
    # entry is checked against what is registered now, and an alias against the families of
    # these settings as well. An Array of SettingsError, empty if nothing is wrong.
    def check
      folded = @event_families.keys.to_set { |name| Internal.fold(name) }
      planned = {}
      errors = check_families(folded, planned)
      @event_aliases.each do |name, uri|
        EventTypes.check_alias(name, uri)
        Internal.plan_alias(planned.dup, folded, name, uri)
      rescue ArgumentError => e
        errors << SettingsError.new(EVENT_ALIAS, name, uri, e.message)
      end
      errors
    end

    # Makes the settings those of the application: registers the families, then the aliases, in
    # the order they were given, a family with its event types. What is registered with the same
    # value already is left as it is.
    #
    # Raises SettingsError for the first setting that is refused, a family with the name or the
    # namespace of another or an alias that is taken for instance; what came before it stays
    # registered.
    def apply
      @event_families.each do |name, family|
        registered = registering(EVENT_FAMILY, name, family.namespace) { EventFamily.register(name, family.namespace) }
        family.event_types.each do |event_type|
          # the entry is the family, what was refused is one of its event types
          registering(EVENT_FAMILY, name, event_type) { registered.register_event_types(event_type) }
        end
      end
      @event_aliases.each do |name, uri|
        registering(EVENT_ALIAS, name, uri) { EventTypes.register_alias(name, uri) }
      end
      nil
    end

    # Whether the other object is settings with the same families and aliases.
    def ==(other)
      other.is_a?(Settings) && other.event_families == @event_families && other.event_aliases == @event_aliases
    end
    alias eql? ==

    # :nodoc:
    def hash
      [@event_families, @event_aliases].hash
    end

    private

    def check_families(folded, planned)
      errors = []
      @event_families.each do |name, family|
        begin
          EventTypes.check_family(name, family.namespace)
        rescue ArgumentError => e
          errors << SettingsError.new(EVENT_FAMILY, name, family.namespace, e.message)
          next
        end
        family.event_types.each do |event_type|
          alias_name, uri = EventTypes.check_family_event_type(name, family.namespace, event_type)
          Internal.plan_alias(planned, folded, alias_name, uri)
        rescue ArgumentError => e
          # the entry is the family, what was refused is one of its event types
          errors << SettingsError.new(EVENT_FAMILY, name, event_type, e.message)
        end
      end
      errors
    end

    def registering(setting, name, value)
      yield
    rescue ArgumentError => e
      raise SettingsError.new(setting, name, value, e.message)
    end
  end

  # Helpers of the library, not API.
  module Internal
    # Notes the alias an event type of a family of some settings would get, and refuses one that
    # another entry of them has taken: the name of a family, or the alias of another event type.
    def self.plan_alias(planned, families, name, uri)
      if families.include?(fold(name))
        raise ArgumentError,
              "the name #{name.inspect} is the one of an event family and cannot be an alias of an event type " \
              "as well"
      end
      existing = (planned[name] ||= uri)
      return if existing == uri

      raise ArgumentError, "the event type alias #{name.inspect} is already mapped to #{existing}, not to #{uri}"
    end
  end
end
