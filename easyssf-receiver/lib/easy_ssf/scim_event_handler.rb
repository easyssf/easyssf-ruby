# frozen_string_literal: true

module EasySsf
  # Implemented by a ScimHandler that wants every SCIM Event of a SET through one method; it may
  # call EasySsf.dispatch_scim_event afterwards.
  #
  # The module documents the duck type: a handler that responds to +on_scim_event+ is one,
  # whether or not it includes the module.
  module ScimEventHandler
    # Handles any SCIM Event of the SET.
    def on_scim_event(event, context)
      raise NotImplementedError, "#{self.class.name} does not implement on_scim_event(event, context)"
    end
  end
end
