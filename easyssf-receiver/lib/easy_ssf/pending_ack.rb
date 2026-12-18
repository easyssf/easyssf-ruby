# frozen_string_literal: true

module EasySsf
  # What the poller owes the transmitter for a SET it fetched (RFC 8936, section 2.2): an
  # acknowledgement that the SET was received and handled, or an error that it was rejected, which
  # goes into the +setErrs+ member of the next poll request. Build one with PendingAck.ack or
  # PendingAck.ack_error.
  #
  # +jti+:: the identifier of the SET.
  # +error+:: the error code of a rejected SET (+invalid_request+, ...), +nil+ for an
  #           acknowledgement.
  # +description+:: describes the error, +nil+ if there is nothing to say.
  PendingAck = Data.define(:jti, :error, :description) do
    # The acknowledgement of a handled SET.
    def self.ack(jti)
      new(jti: jti)
    end

    # The report of a rejected SET.
    def self.ack_error(jti, code, description)
      new(jti: jti, error: code, description: description)
    end

    def initialize(jti:, error: nil, description: nil)
      error = nil if Claims.blank?(error)
      description = nil if Claims.blank?(description)
      super
    end

    # Whether this reports an error rather than acknowledging the SET.
    def error?
      !error.nil?
    end
  end
end
