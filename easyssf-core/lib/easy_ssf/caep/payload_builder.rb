# frozen_string_literal: true

module EasySsf
  module Caep
    # Assembles the payload of a CAEP event for a transmitter or a test: the common claims of
    # CAEP 1.0, section 2, and any event-specific ones.
    #
    #   payload = EasySsf::Caep.new_payload.event_timestamp(Time.now).initiating_entity("admin")
    #     .reason_admin("en", "Policy violation").build
    class PayloadBuilder
      def initialize
        @claims = {}
      end

      # Sets +event_timestamp+, a Time or seconds since the epoch, in seconds since the epoch.
      def event_timestamp(at)
        @claims["event_timestamp"] = at.to_i
        self
      end

      # Sets +initiating_entity+: +admin+, +user+, +policy+ or +system+.
      def initiating_entity(entity)
        @claims["initiating_entity"] = entity
        self
      end

      # Adds a +reason_admin+ in the language, a BCP 47 tag such as +en+.
      def reason_admin(language, reason)
        localized("reason_admin", language, reason)
      end

      # Adds a +reason_user+ in the language.
      def reason_user(language, reason)
        localized("reason_user", language, reason)
      end

      # Sets an event-specific claim such as +credential_type+ or +current_level+; +nil+ removes it.
      def claim(name, value)
        if value.nil?
          @claims.delete(name.to_s)
        else
          @claims[name.to_s] = value
        end
        self
      end

      # The payload as claims, a copy, to pass to SetBuilder#event.
      def build
        Internal.deep_copy(@claims)
      end

      private

      def localized(name, language, text)
        # The reasons are kept as the Hash of a decoded payload, so that Caep.localized reads them
        # back whether the payload was built or received.
        # A copy: a claim before may have given the Hash of the caller, which stays as it is.
        reasons = @claims[name]
        @claims[name] = (reasons.is_a?(Hash) ? reasons : {}).merge(language.to_s => text)
        self
      end
    end
  end
end
