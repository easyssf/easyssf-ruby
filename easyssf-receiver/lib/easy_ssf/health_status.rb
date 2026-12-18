# frozen_string_literal: true

module EasySsf
  # Whether the receiver is in contact with a transmitter.
  class HealthStatus < Enum
    # The transmitter was reached: its metadata was retrieved (push) or the last poll succeeded
    # (poll), and its stream, if it is looked up or managed, is registered.
    HEALTHY = value("healthy")
    # No contact with the transmitter yet. The application starts without it.
    DEGRADED = value("degraded")
    # The last poll failed, or the stream cannot be used.
    UNHEALTHY = value("unhealthy")

    # The worse of the two statuses.
    def worse(other)
      [UNHEALTHY, DEGRADED].find { |status| equal?(status) || other.equal?(status) } || HEALTHY
    end
  end
end
