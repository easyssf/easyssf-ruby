# frozen_string_literal: true

module ExampleTransmitter
  # The assembled application: +rack+ is the Rack application (the Api and the endpoints of the
  # transmitter), +transmitter+ the EasySsf::Transmitting::Transmitter.
  Application = Data.define(:rack, :transmitter)
end
