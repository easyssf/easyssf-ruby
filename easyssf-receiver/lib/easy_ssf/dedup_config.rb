# frozen_string_literal: true

module EasySsf
  # The de-duplication of SETs by +jti+.
  class DedupConfig < Internal::ConfigSection
    # Whether SETs that were already processed are skipped.
    setting :enabled, :boolean, true
    # The number of SET identifiers the in-memory store remembers.
    setting :capacity, :integer, 10_000
    # How long a durable store remembers a processed SET, 7 days by default. Has to cover the time
    # the transmitter keeps trying to deliver a SET.
    setting :retention, :duration, 7 * 86_400
    # How long a SET counts as being handled by the instance that claimed it without renewing the
    # claim, which it does every third of this time while its handlers run; a minute by default.
    setting :lease, :duration, 60
  end
end
