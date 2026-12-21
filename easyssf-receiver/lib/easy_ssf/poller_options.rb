# frozen_string_literal: true

module EasySsf
  # How a Poller polls. Read when the poller works. Start from EasySsf.default_poller_options or
  # PollerOptions.from_config and change what differs with +with+.
  #
  # The members, all keywords of +new+ (durations are seconds, Integer or Float):
  #
  # +ack_store+:: keeps the acknowledgements until a poll request carried them (a PollAckStore);
  #               an InMemoryPollAckStore by default.
  # +policy+:: checks the poll endpoint of the stream and decides which redirects are followed (a
  #            UriPolicy); the strict one (https, or http on loopback) by default.
  # +max_ack_batch+:: the most acknowledgements and error reports one request carries, the rest
  #                   goes with the next one; 1000 by default.
  # +metrics+:: records the polls (a Metrics). Nothing by default.
  # +interval+:: the time between two polls, 30 seconds by default. With long polling, the pause
  #              after a failed request or after a transmitter answered an empty long poll at once.
  # +initial_delay+:: how long the poller waits after Poller#start before the first poll, nothing
  #                   by default.
  # +endpoint_retry+:: how soon the poller looks again while the poll endpoint of the stream is
  #                    not known yet, one second by default; never longer than the interval.
  # +long_polling_hold+:: switches to long polling (RFC 8936, section 2.5) when positive: the
  #                       first request of a poll asks the transmitter to hold it until SETs are
  #                       available (<tt>returnImmediately: false</tt>), and a running poller
  #                       sends the next request as soon as a response was handled. The value is
  #                       how long the transmitter holds a request, part of the agreement with it
  #                       (section 2.2); the request waits that long plus LONG_POLL_MARGIN for the
  #                       response. Zero, the default, is short polling.
  # +allow_empty_response+:: whether an empty body and a JSON object without +sets+ count as a
  #                          poll response without SETs. A poll response is a JSON object with a
  #                          +sets+ member, which is an empty JSON object if there are no SETs
  #                          (RFC 8936, section 2.3); any other answer fails the poll, which this
  #                          relaxes for a transmitter that answers a poll without SETs that way,
  #                          against the RFC. A +sets+ member that is not a JSON object fails the
  #                          poll all the same. +false+ by default.
  # +flush_on_stop+:: whether Poller#stop sends the pending acknowledgements with last requests,
  #                   so that the transmitter does not deliver the SETs again after a restart;
  #                   +true+ by default.
  # +max_events+:: the maximum number of SETs fetched with one request, 100 by default.
  # +transmitter+:: the issuer of the transmitter that is polled, for the metrics and as the key
  #                 of its acknowledgements in the +ack_store+; the poll endpoint if +nil+.
  # +rate_limit_fallback+:: how long to pause polling after a 429 Too Many Requests without a
  #                         +Retry-After+ header; zero, the default, polls again at the regular
  #                         interval.
  # +max_pause+:: the longest pause a +Retry-After+ header or the rate limit fallback can cause,
  #               5 minutes by default.
  # +timeout+:: how long a request that is answered immediately waits for the response;
  #             DEFAULT_HTTP_TIMEOUT if +nil+.
  # +max_response_size+:: the largest poll response read, in bytes; MAX_RESPONSE_SIZE if +nil+.
  # +clock+:: the clock the pauses the transmitter asks for are measured by; the system clock by
  #           default.
  # +logger+:: where the poller logs; EasySsf.logger if +nil+.
  PollerOptions = Data.define(
    :ack_store, :policy, :max_ack_batch, :metrics, :interval, :initial_delay, :endpoint_retry, :long_polling_hold,
    :allow_empty_response, :flush_on_stop, :max_events, :transmitter, :rate_limit_fallback, :max_pause, :timeout,
    :max_response_size, :clock, :logger
  ) do
    # The options of a PollConfig: the interval, the initial delay, the SETs per request, the
    # long polling hold if long polling is on, whether an empty response is allowed, and the rate
    # limit fallback and maximum pause. The rest keeps its default.
    def self.from_config(config)
      new(
        interval: config.interval, initial_delay: config.initial_delay, max_events: config.max_events,
        long_polling_hold: config.long_polling ? config.long_polling_hold : 0,
        allow_empty_response: config.allow_empty_response,
        rate_limit_fallback: config.rate_limit.fallback_backoff, max_pause: config.rate_limit.max_backoff
      )
    end

    def initialize(ack_store: nil, policy: nil, max_ack_batch: 1000, metrics: nil, interval: 30, initial_delay: 0,
                   endpoint_retry: 1, long_polling_hold: 0, allow_empty_response: false, flush_on_stop: true,
                   max_events: 100, transmitter: nil, rate_limit_fallback: 0, max_pause: 300, timeout: nil,
                   max_response_size: nil, clock: nil, logger: nil)
      policy ||= UriPolicy.new
      clock ||= SYSTEM_CLOCK
      super
    end

    # Whether the options ask for long polling.
    def long_polling?
      long_polling_hold.positive?
    end
  end

  # The defaults: short polling every 30 seconds, 100 SETs and 1000 acknowledgements per request,
  # a flush on stop, pauses of at most 5 minutes.
  def self.default_poller_options
    PollerOptions.new
  end
end
