# frozen_string_literal: true

module EasySsf
  # Builds a GenericEvent, see GenericEvent.builder. Besides member for any member it has the
  # members CAEP 1.0, section 2 defines for all its events, which other profiles take over for
  # theirs: when the event happened, who caused it, and why, for administrators and for users.
  class GenericEventBuilder
    # +event_type+ is the event type URI; use GenericEvent.builder, which resolves an alias.
    def initialize(event_type)
      @event_type = event_type
      @payload = {}
    end

    # When the event happened (+event_timestamp+, a Time), which is written in seconds since the
    # epoch.
    def event_timestamp(at)
      member("event_timestamp", at.to_f.floor)
    end

    # Who invoked the event (+initiating_entity+), an InitiatingEntity, its name or Symbol; +nil+
    # to take the member out.
    def initiating_entity(entity)
      member(INITIATING_ENTITY, entity.nil? ? nil : InitiatingEntity.of(entity).value)
    end

    # Adds the reason for administrators in a language (+reason_admin+), a BCP 47 tag such as
    # +en+; call it once per language.
    def reason_admin(language, reason)
      localized("reason_admin", language, reason)
    end

    # Adds the reason for display to the end user in a language (+reason_user+); call it once
    # per language.
    def reason_user(language, reason)
      localized("reason_user", language, reason)
    end

    # A member of the event by its name, with its value as JSON has it: a String, a number, a
    # boolean, an Array or a Hash of these; +nil+ to take the member out.
    #
    # Raises ArgumentError if the name is empty.
    def member(name, value)
      name = name.to_s
      raise ArgumentError, "the name of a member must not be empty" if Claims.blank?(name)

      if value.nil?
        @payload.delete(name)
      else
        @payload[name] = value
      end
      self
    end

    # Members of the event by their names, added to the ones given before; +nil+ for none.
    def members(members)
      (members || {}).each { |name, value| member(name, value) }
      self
    end

    # The event, with the members given so far.
    def build
      GenericEvent.new(@event_type, Internal.deep_copy(@payload))
    end

    private

    def localized(name, language, reason)
      raise ArgumentError, "the language must not be empty" if Claims.blank?(language)
      raise ArgumentError, "the reason must not be empty" if Claims.blank?(reason)

      # A copy: a member before may have given the Hash of the caller, which stays as it is.
      by_language = @payload[name]
      @payload[name] = (by_language.is_a?(Hash) ? by_language : {}).merge(language.to_s => reason)
      self
    end
  end
end
