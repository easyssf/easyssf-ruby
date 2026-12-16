# frozen_string_literal: true

require "easyssf/core"
require "easyssf/core/signing"

module EasySsf
  # Test support for code that receives SETs: TestTransmitter, an in-process transmitter that
  # signs SETs, serves metadata and a JWK Set, issues tokens and emulates stream management and
  # the poll endpoint; the waiting helpers +eventually+ and +during+; ManualClock; and the signing
  # helpers. The port of +easyssf-test+ of the Java library.
  module Testing
  end
end

require_relative "testing/clock"
require_relative "testing/keys"
require_relative "testing/waiting"
require_relative "testing/transmitter"
