# frozen_string_literal: true

# The typed handler for RISC 1.0 events: RiscHandler with one method per kind of event,
# EasySsf.risc_handler that adapts it to the Handler protocol, and EasySsf.dispatch_risc_event.
# The port of +receiver/risc.go+ of the Go port.
module EasySsf
  # Reacts to RISC 1.0 events by kind: EasySsf.risc_handler turns it into a Handler that
  # dispatches every RISC event of a SET to the method of its kind, and #on_other_risc_event for
  # an event type in the RISC namespace this version does not know. Subclass it and override the
  # methods the receiver acts on, the others do nothing; SETs without RISC events are ignored.
  # The +NoopRiscHandler+ of the Go port is this class itself.
  #
  # Each event (a Risc::Event) comes with the EventContext of the SET, whose subject is the
  # account the event is about. Like every handler, an implementation has to be idempotent.
  #
  # The methods run on the thread that handles the SET. A class that cannot subclass this one
  # defines the methods it acts on: a method it does not respond to is not called.
  #
  # A subclass that also defines RiscEventHandler#on_risc_event gets every RISC event through
  # that method instead, and dispatches itself with EasySsf.dispatch_risc_event if it wants to.
  class RiscHandler
    # The account has to change its credential.
    def on_account_credential_change_required(event, context); end

    # The account was permanently deleted.
    def on_account_purged(event, context); end

    # The account was disabled, see Risc::Event#reason.
    def on_account_disabled(event, context); end

    # The account was enabled again.
    def on_account_enabled(event, context); end

    # The identifier of the account changed, see Risc::Event#new_value.
    def on_identifier_changed(event, context); end

    # The identifier was given to someone else.
    def on_identifier_recycled(event, context); end

    # A credential was found compromised, see Risc::Event#credential_type.
    def on_credential_compromise(event, context); end

    # The account takes part in the RISC exchange.
    def on_opt_in(event, context); end

    # The user asked to leave the RISC exchange.
    def on_opt_out_initiated(event, context); end

    # The user withdrew the request to leave.
    def on_opt_out_cancelled(event, context); end

    # The account left the RISC exchange.
    def on_opt_out_effective(event, context); end

    # The account went through a recovery flow.
    def on_recovery_activated(event, context); end

    # The recovery information changed.
    def on_recovery_information_changed(event, context); end

    # All sessions of the account were revoked (deprecated by RISC in favour of
    # +CaepSessionRevoked+).
    def on_sessions_revoked(event, context); end

    # An event in the RISC namespace this version of easyssf does not know (Risc::Kind::OTHER);
    # its attributes are in Risc::Event#payload.
    def on_other_risc_event(event, context); end
  end
end
