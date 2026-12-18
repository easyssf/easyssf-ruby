# frozen_string_literal: true

module EasySsf
  # The receiver was closed (Receiver#close) and cannot start again; the +RuntimeError+ of the
  # Python port.
  class ReceiverClosedError < Error
    def initialize(message = "The SSF receiver was closed, a closed receiver cannot start again")
      super
    end
  end
end
