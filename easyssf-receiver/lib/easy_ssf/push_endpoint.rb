# frozen_string_literal: true

module EasySsf
  # A push endpoint as a framework adapter serves it: the one for all transmitters, a PushHandler,
  # or the one of a single transmitter, PushHandler#for_transmitter. EasySsf::Rack::PushApp takes
  # either.
  #
  # The module documents the duck type; an implementation has to be safe for concurrent use.
  module PushEndpoint
    # Checks the +Authorization+ header before the body is read: the PushResponse to send without
    # reading it, or +nil+ if the body is to be read and passed to #handle.
    def authenticate(authorization_header, delivery: DeliveryMethod::PUSH)
      raise NotImplementedError, "#{self.class.name} does not implement authenticate"
    end

    # Handles a push request: the +Authorization+ header and the body, the SET. Returns a
    # PushResponse.
    def handle(authorization_header, body, delivery: DeliveryMethod::PUSH)
      raise NotImplementedError, "#{self.class.name} does not implement handle"
    end
  end
end
