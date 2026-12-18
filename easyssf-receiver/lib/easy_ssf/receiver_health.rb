# frozen_string_literal: true

module EasySsf
  # The health of the receiver, see Receiver#health; #to_mapping gives the JSON of a health
  # endpoint. The members:
  #
  # +status+:: the worst HealthStatus of the transmitters.
  # +description+:: what the status means.
  # +transmitters+:: the TransmitterHealth of every transmitter, a frozen Array.
  ReceiverHealth = Data.define(:status, :description, :transmitters) do
    def initialize(status:, description:, transmitters: [])
      super(status: status, description: description, transmitters: transmitters.to_a.dup.freeze)
    end

    # The health as a JSON-ready Hash with the keys of the Go port. (+to_h+ is the Hash of the
    # members.)
    def to_mapping
      {
        "status" => status.to_s,
        "description" => description,
        "transmitters" => transmitters.map(&:to_mapping)
      }
    end
  end
end
