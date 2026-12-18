# frozen_string_literal: true

module EasySsf
  # Implemented by a RiscHandler that wants every RISC event of a SET through one method; it may
  # call EasySsf.dispatch_risc_event afterwards.
  #
  # The module documents the duck type: a handler that responds to +on_risc_event+ is one,
  # whether or not it includes the module.
  module RiscEventHandler
    # Handles any RISC event of the SET.
    def on_risc_event(event, context)
      raise NotImplementedError, "#{self.class.name} does not implement on_risc_event(event, context)"
    end
  end
end
