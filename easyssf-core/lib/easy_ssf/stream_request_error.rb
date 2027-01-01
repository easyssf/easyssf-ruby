# frozen_string_literal: true

module EasySsf
  # A stream request a transmitter cannot take, with the member that is wrong, so that the
  # receiver can be told which (SSF 1.0, section 8.1.1.1: 400 for an invalid request). An
  # ArgumentError, Python's +ValueError+.
  class StreamRequestError < ArgumentError
    # The member that was refused, <tt>delivery.endpoint_url</tt> for instance.
    attr_reader :member

    # +member+ is the member that was refused, +message+ what is wrong with it.
    def initialize(member, message)
      super("#{member} #{message}")
      @member = member
    end
  end
end
