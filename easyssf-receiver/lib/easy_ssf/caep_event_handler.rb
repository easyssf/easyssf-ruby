# frozen_string_literal: true

module EasySsf
  # Implemented by a CaepHandler that wants every CAEP event of a SET through one method, to
  # treat all CAEP events alike; it may call EasySsf.dispatch_caep_event afterwards.
  #
  # The module documents the duck type: a handler that responds to +on_caep_event+ is one,
  # whether or not it includes the module.
  module CaepEventHandler
    # Handles any CAEP event of the SET.
    def on_caep_event(event, context)
      raise NotImplementedError, "#{self.class.name} does not implement on_caep_event(event, context)"
    end
  end
end
