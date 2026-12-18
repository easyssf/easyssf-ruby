# frozen_string_literal: true

module EasySsf
  # The receiver is switched off: <tt>easyssf.receiver.enabled</tt> is +false+. The +ErrDisabled+
  # of the Go port.
  class ReceiverDisabledError < Error
    def initialize(message = "the SSF receiver is disabled (#{CONFIGURATION_SECTION}.enabled = false)")
      super
    end
  end
end
