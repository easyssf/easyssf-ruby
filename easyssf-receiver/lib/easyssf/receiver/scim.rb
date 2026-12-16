# frozen_string_literal: true

# The typed handler for SCIM Events (RFC 9967): ScimHandler with one method per operation,
# EasySsf.scim_handler that adapts it to the Handler protocol, and EasySsf.dispatch_scim_event.
# The port of +receiver/scim.go+ of the Go port.
module EasySsf
  # Reacts to SCIM Events (RFC 9967) by operation: EasySsf.scim_handler turns it into a Handler
  # that dispatches every SCIM Event of a SET to the method of its operation. Subclass it and
  # override the methods the receiver acts on, the others do nothing; SETs without SCIM Events
  # are ignored. The +NoopScimHandler+ of the Go port is this class itself.
  #
  # Each event (a Scim::Event) comes with its Scim::Event#subject, the SCIM resource it is about,
  # and the EventContext of the SET for its +jti+, +iss+ and +txn+. Like every handler, an
  # implementation has to be idempotent: a SET is delivered again if any handler failed. The
  # +txn+ claim identifies the underlying transaction across such retransmissions.
  #
  # The methods run on the thread that handles the SET. A class that cannot subclass this one
  # defines the methods it acts on: a method it does not respond to is not called.
  #
  # A subclass that also defines ScimEventHandler#on_scim_event gets every SCIM Event through
  # that method instead, for example to refuse events without a SCIM subject, and dispatches
  # itself with EasySsf.dispatch_scim_event if it wants to.
  class ScimHandler
    # The resource joined the event feed (<tt>feed:add</tt>).
    def on_feed_add(event, context); end

    # The resource left the event feed (<tt>feed:remove</tt>).
    def on_feed_remove(event, context); end

    # The resource was created (<tt>prov:create:notice</tt> or <tt>prov:create:full</tt>).
    def on_create(event, context); end

    # The resource was modified with SCIM PATCH (<tt>prov:patch:notice</tt> or
    # <tt>prov:patch:full</tt>).
    def on_patch(event, context); end

    # The resource was replaced with SCIM PUT (<tt>prov:put:notice</tt> or <tt>prov:put:full</tt>).
    def on_put(event, context); end

    # The resource was deleted (<tt>prov:delete</tt>).
    def on_delete(event, context); end

    # The resource was activated (<tt>prov:activate</tt>).
    def on_activate(event, context); end

    # The resource was deactivated (<tt>prov:deactivate</tt>).
    def on_deactivate(event, context); end

    # An asynchronous SCIM request completed (<tt>misc:asyncresp</tt>).
    def on_async_response(event, context); end
  end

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

  # The Handler an EasySsf.scim_handler returns.
  class ScimAdapter
    include Handler

    # The method of a ScimHandler for each operation.
    METHODS = {
      Scim::Operation::FEED_ADD => :on_feed_add,
      Scim::Operation::FEED_REMOVE => :on_feed_remove,
      Scim::Operation::CREATE => :on_create,
      Scim::Operation::PATCH => :on_patch,
      Scim::Operation::PUT => :on_put,
      Scim::Operation::DELETE => :on_delete,
      Scim::Operation::ACTIVATE => :on_activate,
      Scim::Operation::DEACTIVATE => :on_deactivate,
      Scim::Operation::ASYNC_RESPONSE => :on_async_response
    }.freeze

    def initialize(handler)
      @handler = handler
      freeze
    end

    # The name of the SCIM handler, for the log.
    def name
      "scim_handler(#{@handler.class.name || @handler.class.inspect})"
    end

    # Dispatches every SCIM Event of the SET, in the order of their event type URIs.
    def handle(context)
      Scim::Event.in_token(context.event_token).each do |event|
        if @handler.respond_to?(:on_scim_event)
          @handler.on_scim_event(event, context)
        else
          EasySsf.dispatch_scim_event(@handler, event, context)
        end
      end
      nil
    end

    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end
  private_constant :ScimAdapter

  class << self
    # Calls the method of +handler+ for the operation of the event; an unknown operation is
    # ignored, and a method the handler does not respond to is not called.
    def dispatch_scim_event(handler, event, context)
      method = ScimAdapter::METHODS[event.operation]
      handler.public_send(method, event, context) if !method.nil? && handler.respond_to?(method)
      nil
    end

    # Turns a ScimHandler into a Handler that gets every SET and dispatches its SCIM Events; the
    # +Scim+ of the Go port. Give the result to the receiver.
    def scim_handler(handler)
      ScimAdapter.new(handler)
    end
  end
end
