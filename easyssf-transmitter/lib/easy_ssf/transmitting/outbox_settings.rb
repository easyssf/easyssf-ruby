# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The numbers of the outbox, all durations in seconds.
    #
    # +backoff+:: how long a failed push waits for its next attempt, attempt by attempt. A push
    #             is given up after one attempt more than there are waits, so that the last one
    #             is waited as well: nine attempts within about 31 hours by default. An outage of
    #             a receiver over a night and a working day is waited out, a receiver that is
    #             gone is given up after that.
    # +interval+:: how often the drainer looks for entries that are due, besides when a SET is
    #              queued: what picks up a SET whose push after the commit of a transaction did
    #              not happen.
    # +delivered_retention+:: how long a delivered entry is kept, during which a SET with its
    #                         +jti+ is not queued again.
    # +dead_letter_retention+:: how long an entry that was given up is kept.
    # +pending_max_age+:: how long a SET waits to be fetched before it is given up.
    # +push_timeout+:: the most one push takes, body included.
    # +claim_lease+:: how long a push holds a SET it is pushing. A claim that was left behind
    #                 ends after this time, and the SET is pushed again.
    OutboxSettings = Data.define(:backoff, :interval, :delivered_retention, :dead_letter_retention,
                                 :pending_max_age, :push_timeout, :claim_lease) do
      def initialize(backoff: [1, 5, 30, 120, 600, 3600, 6 * 3600, 24 * 3600], interval: 5,
                     delivered_retention: 3600, dead_letter_retention: 7 * 24 * 3600,
                     pending_max_age: 7 * 24 * 3600, push_timeout: 10, claim_lease: 300)
        super(backoff: backoff.to_a.dup.freeze, interval: interval, delivered_retention: delivered_retention,
              dead_letter_retention: dead_letter_retention, pending_max_age: pending_max_age,
              push_timeout: push_timeout, claim_lease: claim_lease)
      end

      # After how many failed attempts a push is given up.
      def max_attempts
        backoff.length + 1
      end
    end
  end
end
