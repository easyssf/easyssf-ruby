# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A SET as a tracer is told of it: the +issuer+ of the transmitter, the name of the
    # +receiver+ of the stream, the +stream_id+, the +jti+ of the SET and its +event_type+ as a
    # URI.
    QueuedSet = Data.define(:issuer, :receiver, :stream_id, :jti, :event_type)
  end
end
