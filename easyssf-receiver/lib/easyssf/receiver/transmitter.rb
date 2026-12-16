# frozen_string_literal: true

# The transmitter as the receiver sees it: its metadata, how it is reached and what its URLs must
# look like, the access token to call it with, and everything the receiver holds for it; a port of
# +receiver/transmitter.go+ of the Go port and of +org.easyssf.receiver.transmitter+.
#
# Every call to a transmitter goes through EasySsf.send_request, EasySsf.exchange or
# EasySsf.get_json: a per-call timeout, the Authorizer of the transmitter, retries per
# RetryOptions, one more try with a fresh token after a 401, and redirects followed by hand
# through UriPolicy#check_redirect.
#
# The parts: +transmitter/http+ (UriPolicy, HttpResponse and the calls), +transmitter/tokens+
# (TokenProvider and the built-in providers), +transmitter/metadata+ (MetadataResolver), and here
# the Transmitter with its health.

require_relative "errors"
require_relative "config"
require_relative "authorizer"
require_relative "transmitter/http"
require_relative "transmitter/tokens"
require_relative "transmitter/metadata"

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

  # The health of one transmitter, see Transmitter#health. The members, all keywords of +new+:
  #
  # +status+:: the HealthStatus.
  # +name+:: the name of the transmitter.
  # +issuer+:: its issuer.
  # +delivery+:: <tt>"push"</tt> or <tt>"poll"</tt>.
  # +metadata_resolved+:: whether the metadata was retrieved.
  # +jwks_uri+:: the JWK Set location from the metadata, +nil+ if unknown.
  # +stream_id+:: the identifier of the stream, once known.
  # +stream_registration+:: the state of the stream registration, +nil+ if the stream is neither
  #                         looked up nor managed.
  # +stream_registration_error+:: why the stream registration failed.
  # +last_poll_at+:: when the transmitter was last polled (a Time).
  # +last_successful_poll_at+:: when the transmitter was last polled successfully.
  # +poll_error+:: why the last poll failed.
  # +pending_acks+:: the number of acknowledgements and error reports waiting for the next poll
  #                  request.
  # +paused_until+:: until when the transmitter asked not to be polled.
  TransmitterHealth = Data.define(
    :status, :name, :issuer, :delivery, :metadata_resolved, :jwks_uri, :stream_id, :stream_registration,
    :stream_registration_error, :last_poll_at, :last_successful_poll_at, :poll_error, :pending_acks, :paused_until
  ) do
    def initialize(status:, name:, issuer:, delivery:, metadata_resolved: false, jwks_uri: nil, stream_id: nil,
                   stream_registration: nil, stream_registration_error: nil, last_poll_at: nil,
                   last_successful_poll_at: nil, poll_error: nil, pending_acks: 0, paused_until: nil)
      super
    end

    # The health as a JSON-ready Hash with the keys of the Go port, for a health endpoint. (+to_h+
    # is the Hash of the members.)
    def to_mapping
      health = {
        "status" => status.to_s, "name" => name, "issuer" => issuer, "delivery" => delivery,
        "metadataResolved" => metadata_resolved, "pendingAcks" => pending_acks
      }
      {
        "jwksUri" => jwks_uri, "streamId" => stream_id, "streamRegistration" => stream_registration,
        "streamRegistrationError" => stream_registration_error, "pollError" => poll_error
      }.each { |key, value| health[key] = value.to_s unless value.nil? || value.to_s.empty? }
      {
        "lastPollAt" => last_poll_at, "lastSuccessfulPollAt" => last_successful_poll_at,
        "pausedUntil" => paused_until
      }.each { |key, time| health[key] = time.utc.iso8601 unless time.nil? }
      health
    end
  end

  # One transmitter as the receiver holds it: its settings, how its SETs are verified, how it is
  # called, the stream of the receiver at it, and the background work for it. The receiver builds
  # one per configured transmitter, +transmitter_customizers+ replace parts before the receiver is
  # assembled, and an application that assembles a receiver by hand fills one in directly. A plain
  # mutable object: it is filled before it is started and not changed afterwards.
  class Transmitter
    # The name of the transmitter, +default+ for an unnamed one.
    attr_accessor :name
    # The issuer of the transmitter, the +iss+ of its SETs.
    attr_accessor :issuer
    # The settings the transmitter was built from (a TransmitterConfig), the defaults if it was not.
    attr_accessor :config
    # Resolves the metadata of the transmitter, a MetadataResolver.
    attr_accessor :metadata
    # Supplies the JWK Set the SETs are verified against, a JwkSetSource.
    attr_accessor :keys
    # Verifies the SETs of the transmitter, a Verifier.
    attr_accessor :verifier
    # Authenticates the receiver at the transmitter, a TokenProvider; +nil+ if the transmitter is
    # not called.
    attr_accessor :tokens
    # What the calls to the transmitter go through, an Authorizer: the bearer token of #tokens and
    # the configured headers.
    attr_accessor :authorizer
    # Calls the stream management API, a StreamClient; +nil+ if the transmitter is not called.
    attr_accessor :stream_client
    # Holds the stream of the receiver at the transmitter once it is known, a ReceiverStream.
    attr_accessor :stream
    # Validates verification events of the transmitter, a StreamVerification; one that checks the
    # identifier of #stream by default.
    attr_accessor :verification
    # Looks the stream up or registers it, a StreamRegistrar; +nil+ if the stream is neither
    # looked up nor managed.
    attr_accessor :registrar
    # The Poller that polls the transmitter; +nil+ with push delivery.
    attr_accessor :poller
    # Whether #start starts the poller; <tt>poll.auto-startup</tt>.
    attr_accessor :auto_start_polling
    # The +Authorization+ header the transmitter has to send to the push endpoint, +nil+ if none
    # is expected.
    attr_accessor :push_authorization_header

    def initialize(name: DEFAULT_TRANSMITTER_NAME, issuer: nil, config: nil, metadata: nil, keys: nil,
                   verifier: nil, tokens: nil, authorizer: nil, stream_client: nil, stream: nil, verification: nil,
                   registrar: nil, poller: nil, auto_start_polling: false, push_authorization_header: nil)
      @name = name
      @issuer = issuer
      @config = config || TransmitterConfig.new
      @metadata = metadata
      @keys = keys
      @verifier = verifier
      @tokens = tokens
      @authorizer = authorizer
      @stream_client = stream_client
      @stream = stream
      @verification = verification
      @registrar = registrar
      @poller = poller
      @auto_start_polling = auto_start_polling
      @push_authorization_header = push_authorization_header
    end

    # The name and issuer.
    def to_s
      "#{@name} (#{@issuer})"
    end

    # The name, the issuer and which parts there are; not the header the push endpoint expects.
    def inspect
      parts = %i[metadata keys verifier tokens authorizer stream_client stream verification registrar poller]
              .reject { |part| public_send(part).nil? }
      "#<#{self.class.name} name=#{@name.inspect} issuer=#{@issuer.inspect} parts=#{parts.join(",")}>"
    end

    # Starts the background work: looking up or registering the stream, and polling. The first
    # poll follows the registration at once: the registrar wakes the poller. Returns at once, the
    # work runs in the threads of the registrar and the poller.
    def start
      unless @registrar.nil?
        poller = @poller
        @registrar.add_listener(->(_) { poller.wake_up }) unless poller.nil?
        @registrar.start
      end
      @poller.start if !@poller.nil? && @auto_start_polling
      nil
    end

    # Stops the background work and sends the acknowledgements the poller owes.
    def stop
      @poller&.stop
      @registrar&.stop
      nil
    end

    # The +critical_subject_members+ the transmitter declares in its metadata, empty if none or
    # the metadata is not resolved yet: a SET of the transmitter was verified with its keys
    # before, so the metadata is the resolved one.
    def critical_subject_members
      @metadata&.resolved&.critical_subject_members || []
    end

    # The health of the transmitter as of now (a TransmitterHealth), from what the receiver
    # already knows; the transmitter is not called.
    def health
      status = HealthStatus::DEGRADED
      resolved = @metadata&.resolved
      status = HealthStatus::HEALTHY unless resolved.nil?
      registration = registration_error = nil
      unless @registrar.nil?
        state = @registrar.state
        registration = state.to_s
        registration_error = @registrar.last_error
        if state.equal?(StreamRegistrarState::FAILED)
          status = HealthStatus::UNHEALTHY
        elsif !state.equal?(StreamRegistrarState::REGISTERED)
          status = HealthStatus::DEGRADED
        end
      end
      poll = {}
      unless @poller.nil?
        poll = {
          pending_acks: @poller.pending_ack_count.to_i, last_poll_at: @poller.last_poll_at,
          last_successful_poll_at: @poller.last_successful_poll_at, paused_until: @poller.paused_until,
          poll_error: Internal.empty?(@poller.last_poll_error) ? nil : @poller.last_poll_error
        }
        if !poll[:poll_error].nil?
          status = HealthStatus::UNHEALTHY
        elsif poll[:last_successful_poll_at].nil? && !status.equal?(HealthStatus::UNHEALTHY)
          status = HealthStatus::DEGRADED
        end
      end
      TransmitterHealth.new(
        status: status, name: @name, issuer: @issuer, delivery: @poller.nil? ? "push" : "poll",
        metadata_resolved: !resolved.nil?, jwks_uri: resolved&.jwks_uri, stream_id: @stream&.stream_id,
        stream_registration: registration,
        stream_registration_error: Internal.empty?(registration_error) ? nil : registration_error, **poll
      )
    end
  end
end
