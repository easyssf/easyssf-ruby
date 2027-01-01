# frozen_string_literal: true

module EasySsf
  # A setting that was refused, with the entry it is, so that an integration can say it with the
  # name of its key. An ArgumentError, as what EventFamily.register and EventTypes.register_alias
  # raise.
  class SettingsError < ArgumentError
    # Which setting: Settings::EVENT_FAMILY or Settings::EVENT_ALIAS.
    attr_reader :setting
    # The name of the entry: of the family, or the alias.
    attr_reader :name
    # Its value: the namespace, or the event type URI; for an event type of a family that was
    # refused, what names it.
    attr_reader :value

    # +setting+ is which setting, +name+ the entry, +value+ its value and +message+ what is wrong.
    def initialize(setting, name, value, message)
      super(message)
      @setting = setting
      @name = name
      @value = value
    end
  end
end
