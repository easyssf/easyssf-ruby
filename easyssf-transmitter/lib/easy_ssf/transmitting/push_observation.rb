# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What a tracer learns of one push while it is observed. +outcome+ is what became of the
    # push, in a word such as +delivered+ or +retry+ (a PushMetricOutcome): set by the
    # transmitter before the observation ends, +nil+ if the push did not come to an end.
    PushObservation = Struct.new(:outcome)
  end
end
