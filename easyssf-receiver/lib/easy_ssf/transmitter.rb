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
# The parts: UriPolicy and HttpResponse with the calls (<tt>http_response.rb</tt>), TokenProvider
# and the built-in providers, MetadataResolver, and here the Transmitter; its health is
# TransmitterHealth with a HealthStatus.
module EasySsf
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
    # The issuers the transmitter is responsible for besides its own (an Array); its events take
    # effect on the users, sessions and tokens of its own issuer and these only, see
    # EventContext#subject_issuers. An identity provider is responsible for its own users; a
    # transmitter that is a service of its own, next to the identity provider that issues the
    # tokens, is given the issuer of that.
    attr_accessor :subject_issuers

    def initialize(name: DEFAULT_TRANSMITTER_NAME, issuer: nil, config: nil, metadata: nil, keys: nil,
                   verifier: nil, tokens: nil, authorizer: nil, stream_client: nil, stream: nil, verification: nil,
                   registrar: nil, poller: nil, auto_start_polling: false, push_authorization_header: nil,
                   subject_issuers: nil)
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
      @subject_issuers = subject_issuers.nil? ? [] : subject_issuers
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

    # Stops the background work and sends the acknowledgements the poller owes. The registrar is
    # stopped whatever the poller did; a failure of the poller is raised after.
    def stop
      begin
        @poller&.stop
      ensure
        @registrar&.stop
      end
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
