# frozen_string_literal: true

# The configured receiver: EasySsf::Receiver assembles the parts for every configured transmitter
# from a ReceiverConfig, as the Spring Boot auto-configuration, the .NET +AddSsfReceiver+ and the
# Rust +SsfReceiver+ do; a port of +receiver/receiver.go+ of the Go port and of +receiver.py+ of
# the Python port. The parts of one transmitter are built by Internal::TransmitterAssembly.
#
# This file is also the entry point of the +easyssf-receiver+ gem, an SSF receiver, framework
# independent and thread based: SET verification, de-duplication, push and poll delivery, stream
# management, typed CAEP, RISC and SCIM handlers, token revocation, session termination and
# metrics; the port of +easyssf-receiver+ of the Java library. It requires the core and the files
# of the receiver in dependency order, one constant per file as Zeitwerk would look for it
# (EasySsf::JwtVerifier is <tt>easy_ssf/jwt_verifier.rb</tt>), and holds what belongs to the
# module itself: the clock and the logger. <tt>require "easy_ssf/rack"</tt> mounts the push
# endpoint on any Rack framework.

require "logger"
require "easy_ssf"

require_relative "error"
require_relative "rejected_error"
require_relative "transmitter_unavailable_error"
require_relative "in_progress_error"
require_relative "handling_error"
require_relative "store_error"
require_relative "configuration_error"
require_relative "event_context"
require_relative "handler"
require_relative "handler_func"
require_relative "for_event_handler"
require_relative "typed_event_handler"
require_relative "unknown_event_type_error"
require_relative "event_action"
require_relative "event_action_handler"
require_relative "logging_event_action"
require_relative "jti_claim_state"
require_relative "jti_claim"
require_relative "jti_dedup_store"
require_relative "storable_issuer_checker"
require_relative "in_memory_jti_dedup_store"
require_relative "set_outcome"
require_relative "metrics"
require_relative "noop_metrics"
require_relative "data_size"
require_relative "internal/setting"
require_relative "internal/config_section"
require_relative "private_key_jwt_config"
require_relative "client_assertion_config"
require_relative "o_auth2_config"
require_relative "stream_config"
require_relative "rate_limit_config"
require_relative "poll_config"
require_relative "set_validation_config"
require_relative "push_config"
require_relative "transmitter_config"
require_relative "retry_config"
require_relative "http_config"
require_relative "dedup_config"
require_relative "revocation_config"
require_relative "session_termination_config"
require_relative "data_config"
require_relative "receiver_config"
require_relative "endpoint"
require_relative "authorizer"
require_relative "token_invalidator"
require_relative "authorizer_func"
require_relative "no_authorization"
require_relative "bearer_token"
require_relative "static_headers"
require_relative "endpoint_headers"
require_relative "authorizers"
require_relative "retry_options"
require_relative "internal/raw_query"
require_relative "uri_policy_error"
require_relative "response_too_large_error"
require_relative "uri_policy"
require_relative "http_response"
require_relative "token_provider"
require_relative "fixed_token"
require_relative "no_token"
require_relative "client_assertion_provider"
require_relative "client_assertion_provider_func"
require_relative "file_client_assertion_provider"
require_relative "client_assertion_signer"
require_relative "client_credentials_options"
require_relative "client_credentials_token_provider"
require_relative "metadata_resolver"
require_relative "health_status"
require_relative "transmitter_health"
require_relative "transmitter"
require_relative "jwk"
require_relative "jwk_set"
require_relative "jwk_set_source"
require_relative "static_jwk_set"
require_relative "http_jwk_set_source"
require_relative "set_policy"
require_relative "max_age_policy"
require_relative "verifier"
require_relative "knows_issuer"
require_relative "verifier_options"
require_relative "jwt_verifier"
require_relative "issuer_routing_verifier"
require_relative "policy_verifier"
require_relative "processing_outcome"
require_relative "processing_result"
require_relative "processor_options"
require_relative "processor"
require_relative "push_response"
require_relative "push_endpoint"
require_relative "push_handler"
require_relative "stream_error"
require_relative "issuer_mismatch_error"
require_relative "stream_client"
require_relative "receiver_stream"
require_relative "stream_verification"
require_relative "stream_registrar_state"
require_relative "stream_registrar"
require_relative "pending_ack"
require_relative "poll_ack_store"
require_relative "in_memory_poll_ack_store"
require_relative "poll_endpoint"
require_relative "poller_options"
require_relative "internal/unstored_acks"
require_relative "poll_error"
require_relative "poller"
require_relative "token_claims"
require_relative "token_revocation_store"
require_relative "in_memory_token_revocation_store"
require_relative "token_revocation_handler"
require_relative "session_terminator"
require_relative "session_reauthenticator"
require_relative "session_terminator_func"
require_relative "session_termination_handler"
require_relative "caep_handler"
require_relative "caep_event_handler"
require_relative "caep_adapter"
require_relative "risc_handler"
require_relative "risc_event_handler"
require_relative "risc_adapter"
require_relative "scim_handler"
require_relative "scim_event_handler"
require_relative "scim_adapter"
require_relative "internal/late_bound_verifier"
require_relative "internal/through_connection"
require_relative "internal/transmitter_assembly"
require_relative "receiver_disabled_error"
require_relative "receiver_closed_error"
require_relative "receiver_health"

module EasySsf
  # The system clock: now in UTC. A clock is anything that responds to +call+ and returns a Time;
  # tests replace it with a +ManualClock+.
  SYSTEM_CLOCK = -> { Time.now.utc }

  class << self
    # The logger the components of the receiver write to unless they are given one: a Logger on
    # +$stderr+ at +WARN+ until replaced.
    def logger
      @logger ||= Logger.new($stderr, level: Logger::WARN, progname: "easyssf")
    end

    # Replaces the default logger, for example with <tt>Rails.logger</tt>.
    attr_writer :logger
  end

  # Assembles the parts for every configured transmitter from a ReceiverConfig: metadata
  # resolution, JWK Set source, verifier, token provider, stream client, dedup store, processor
  # with the handlers, the push handler, token revocation, session termination, and per
  # transmitter the stream registrar and the poller. #start runs the stream registration and
  # polling in the background, #health reports what the receiver knows.
  #
  # Nothing is started and the transmitter is not contacted by the constructor: call #start for
  # that, or use #run or Receiver.open with a block. The push handler works at once.
  #
  #   config = EasySsf::ReceiverConfig.from_hash(YAML.safe_load_file("ssf.yml").dig("easyssf", "receiver"))
  #   receiver = EasySsf::Receiver.new(config, handlers: [EasySsf.for_event("CaepSessionRevoked") { |context| ... }])
  #   receiver.start # returns at once
  #   ...
  #   receiver.close # at exit
  #
  # == Threads
  #
  # The receiver has no thread of its own: #start starts the threads of the registrars and
  # pollers of its transmitters and returns at once, #stop signals and joins them. Threads do not
  # survive +fork+: with a forking server (Puma in cluster mode, Unicorn, Passenger) build or at
  # least start the receiver in the worker, after the fork, see EasySsf::Rack.start.
  #
  # Safe for concurrent use. #start, #stop and #close exclude each other. A handler runs on the
  # thread that delivered its SET: the thread of the request for push, the thread of the poller
  # for poll. A handler must not call #stop or #close of the receiver while another thread does:
  # that one waits for the handler.
  class Receiver
    # The configuration the receiver was built from, a ReceiverConfig.
    attr_reader :config
    # The Faraday::Connection the transmitters are called with: the given one, or the one of the
    # receiver's own that sends through it with the configured +user-agent+.
    attr_reader :http_client
    # The Processor every SET goes through, for a framework without an adapter, or to process
    # SETs received another way.
    attr_reader :processor
    # The push endpoint for all transmitters, a PushHandler; mount it at #push_endpoint_path with
    # EasySsf::Rack.push_app. It is there whatever <tt>easyssf.receiver.push.endpoints</tt> says:
    # #push_endpoints are the endpoints that setting asks for, which EasySsf::Rack.push_app_for
    # serves.
    attr_reader :push_handler
    # The store the session-revoked events fill, a TokenRevocationStore. Give it to
    # EasySsf::Rack::RevocationMiddleware.
    attr_reader :token_revocation_store
    # The de-duplication store, a JtiDedupStore; +nil+ if de-duplication is off.
    attr_reader :jti_dedup_store
    # The store of the acknowledgements the pollers owe, a PollAckStore.
    attr_reader :poll_ack_store
    # What the receiver records with, a Metrics.
    attr_reader :metrics
    # Where the receiver logs.
    attr_reader :logger

    # Builds a receiver (see ::new), starts it, gives it to the block and closes it when the
    # block returns or raises, as <tt>File.open</tt> does with a file. Returns what the block
    # returns.
    #
    #   EasySsf::Receiver.open(config, handlers: [audit]) { |receiver| sleep }
    def self.open(config, **parts, &block)
      raise ArgumentError, "Receiver.open needs a block, use Receiver.new and #start without one" if block.nil?

      new(config, **parts).run(&block)
    end

    # +config+ is the ReceiverConfig, validated first; the event aliases it names are registered
    # only after the whole configuration passed. Nothing is started. The parts, all optional:
    #
    # +handlers+:: the handlers of the application, called in order for every verified SET after
    #              the built-in revocation and session termination handlers; a Handler or anything
    #              that responds to +call+ each.
    # +http_client+:: the Faraday::Connection the transmitters are called with; the
    #                 +TestTransmitter+ of +easyssf-test+ hands one out that answers in-process.
    #                 A new one with the default adapter and no middleware if +nil+. The timeout
    #                 of <tt>easyssf.receiver.http</tt> applies per call, so that a long poll can
    #                 wait longer than the other calls. The connection is never changed: a
    #                 configured +user-agent+ is sent by a connection of the receiver's own that
    #                 sends through the given one.
    # +clock+:: replaces the system clock, for tests.
    # +metrics+:: records what the receiver does (a Metrics); nothing by default.
    # +dedup_store+:: replaces the in-memory dedup store with a JtiDedupStore that is shared
    #                 between instances.
    # +revocation_store+:: replaces the in-memory revocation store, a TokenRevocationStore.
    # +poll_ack_store+:: replaces the in-memory store of the acknowledgements a poller owes, a
    #                    PollAckStore.
    # +session_terminator+:: ends the server-side sessions of the application when a session event
    #                        arrives, see SessionTerminationHandler and
    #                        <tt>easyssf.receiver.session-termination</tt>; a SessionTerminator or
    #                        anything that responds to +call+ and takes the subject and the
    #                        issuers the transmitter is responsible for.
    # +client_assertion_provider+:: provides the JWT the receiver authenticates with at the token
    #                               endpoint, for a transmitter with
    #                               <tt>oauth2.client-authentication-method = client-assertion</tt>
    #                               and no <tt>oauth2.client-assertion.file</tt>; a
    #                               ClientAssertionProvider or anything that responds to +call+.
    # +transmitter_customizers+:: replace parts of any Transmitter before the receiver is
    #                             assembled, for example the +keys+ of the one named +okta+:
    #                             callables that are given the Transmitter, every one, the default
    #                             one included; Transmitter#name tells which.
    # +event_actions+:: the actions of the application, each an EventAction, by the names
    #                   <tt>easyssf.receiver.event-actions</tt> maps event types to; one with the
    #                   name of an action of the receiver (+log+, +terminate-session+, ...)
    #                   replaces it.
    # +policies+:: what the application demands of a verified SET, of every transmitter, each a
    #              SetPolicy, asked after the policy of the configuration
    #              (<tt>set-validation.max-age</tt> and <tt>event-max-age</tt>). They hold for the
    #              verifier a transmitter has in the end, also one a customizer put in
    #              (EasySsf.apply_policies).
    # +logger+:: where the receiver logs; EasySsf.logger by default.
    #
    # Raises ReceiverDisabledError if +enabled+ is +false+, and ConfigurationError if the
    # configuration is invalid, with every failure, or if two transmitters have the same issuer
    # after the customizers ran.
    def initialize(config, handlers: [], http_client: nil, clock: nil, metrics: nil, dedup_store: nil,
                   revocation_store: nil, poll_ack_store: nil, session_terminator: nil,
                   client_assertion_provider: nil, transmitter_customizers: [], policies: [],
                   event_actions: [], logger: nil)
      raise ReceiverDisabledError unless config.enabled

      config.validate
      # the families and aliases take effect only now, after the whole configuration passed:
      # validate itself changes nothing
      begin
        config.settings.apply
      rescue SettingsError => e
        raise ConfigurationError, ["#{CONFIGURATION_SECTION}.#{e.setting}.#{e.name}: #{e.message}"]
      end
      @policies = Array(policies).dup.freeze
      @config = config
      @logger = logger.nil? ? EasySsf.logger : logger
      @clock = clock.nil? ? SYSTEM_CLOCK : clock
      @metrics = metrics.nil? ? NoopMetrics.new : metrics
      @assertions = client_assertion_provider
      connect(http_client)
      # start, stop and close exclude each other; never held by a thread of a transmitter
      @lifecycle = Mutex.new
      @started = false
      @closed = false

      dedup = config.dedup
      @jti_dedup_store = nil
      if dedup.enabled
        @jti_dedup_store =
          dedup_store || InMemoryJtiDedupStore.new(dedup.capacity, lease: dedup.lease, clock: @clock)
      end
      @token_revocation_store =
        revocation_store || InMemoryTokenRevocationStore.new(ttl: config.revocation.ttl, clock: @clock)
      @poll_ack_store = poll_ack_store.nil? ? InMemoryPollAckStore.new : poll_ack_store

      @transmitters = []
      @by_issuer = {}
      # the issuer of a SET selects the transmitter that verifies it; the transmitters are built
      # after the processor, as their pollers need it, and before anything runs, so the routing
      # verifier is bound once they are
      routing = Internal::LateBoundVerifier.new
      @processor = build_processor(routing, session_terminator, Array(event_actions), handlers)
      routing.verifier = IssuerRoutingVerifier.new(build_transmitters(Array(transmitter_customizers)))
      @transmitters.freeze
      @by_issuer.freeze

      # with one transmitter the header is checked before the SET is even parsed
      @push_handler =
        if @transmitters.size == 1
          PushHandler.new(@processor, expected_authorization_header: @transmitters.first.push_authorization_header)
        else
          PushHandler.by_issuer(@processor, method(:push_authorization_header_of))
        end
    end

    # -- what the receiver holds -----------------------------------------------------------------------

    # The configured transmitters (Transmitter), the default one first, then by name; a copy.
    def transmitters
      @transmitters.dup
    end

    # The Transmitter with the given name, +nil+ if there is none.
    def transmitter(name)
      name = name.to_s
      @transmitters.find { |transmitter| transmitter.name == name }
    end

    # The Transmitter with the given issuer, +nil+ if there is none.
    def transmitter_by_issuer(issuer)
      @by_issuer[issuer]
    end

    # The short name of a transmitter, for labels such as metric tags, where its issuer would be
    # long: the name of the transmitter with the given issuer, or the issuer itself if no
    # transmitter has it.
    def name_of(issuer)
      transmitter = @by_issuer[issuer]
      transmitter.nil? ? issuer : transmitter.name
    end

    # The push endpoint of the transmitter with the given name alone (a PushEndpoint), +nil+ if
    # there is no such transmitter or it does not deliver by push: it accepts only the SETs and
    # the +Authorization+ header of that transmitter, and checks the header before the body is
    # read. #push_endpoints has it at #push_endpoint_path followed by the name.
    def push_handler_for(name)
      transmitter = transmitter(name)
      return nil if transmitter.nil? || !transmitter.poller.nil?

      @push_handler.for_transmitter(transmitter.issuer)
    end

    # The push endpoints <tt>easyssf.receiver.push.endpoints</tt> asks for, by their path (a
    # Hash of PushEndpoint): with +shared+, the default, the endpoint for all transmitters at
    # #push_endpoint_path; with +per-transmitter+, an endpoint for every transmitter that delivers
    # by push at #push_endpoint_path followed by its name, <tt>/ssf/push/default</tt> and
    # <tt>/ssf/push/<name></tt>; with +both+, all of them. Serve them with
    # EasySsf::Rack.push_endpoints_app, which answers any other path with 404, or mount each with
    # the router of a framework.
    #
    # The endpoint of a transmitter checks the +expected-auth-header+ of that transmitter before
    # it reads the body, which the shared endpoint of a receiver with several transmitters cannot,
    # and rejects a valid SET of another transmitter of the receiver with +invalid_issuer+.
    def push_endpoints
      mode = @config.push.push_endpoints
      shared = @config.push.endpoint_path
      endpoints = {}
      endpoints[shared] = @push_handler unless mode == PUSH_ENDPOINTS_PER_TRANSMITTER
      unless mode == PUSH_ENDPOINTS_SHARED
        below = "#{shared.sub(%r{/+\z}, "")}/"
        @transmitters.each do |transmitter|
          endpoint = push_handler_for(transmitter.name)
          endpoints[below + transmitter.name] = endpoint unless endpoint.nil?
        end
      end
      endpoints
    end

    # Where #push_handler should be mounted, <tt>easyssf.receiver.push.endpoint-path</tt>.
    def push_endpoint_path
      @config.push.endpoint_path
    end

    # Whether #start was called and #stop was not.
    def started?
      @started
    end

    # Whether #close was called: the receiver's own connections are closed and it cannot start
    # again.
    def closed?
      @closed
    end

    # -- lifecycle ---------------------------------------------------------------------------------------

    # Registers the streams and starts polling in the background, for every transmitter
    # configured for it; it returns at once, the work runs on the threads of the registrars and
    # pollers. Calling it again while started has no effect; after #stop, #start starts the work
    # again, after #close it cannot. When a transmitter fails to start, the ones started before
    # it are stopped again and the receiver is left as before the call, so that a later #start
    # tries again. Returns the receiver.
    #
    # Raises ReceiverClosedError when the receiver was closed.
    def start
      @lifecycle.synchronize do
        raise ReceiverClosedError if @closed
        next if @started

        start_transmitters
        @started = true
      end
      self
    end

    # Ends the background work and waits for its threads: pollers send the acknowledgements they
    # owe, registrars delete streams configured for it. Every transmitter is stopped even when
    # one fails to; the first failure is raised afterwards. Without a #start before, and when
    # called again, it does nothing.
    def stop
      @lifecycle.synchronize { stop_transmitters }
      nil
    end

    # Stops the receiver (#stop) and closes the connections it made itself
    # (<tt>Faraday::Connection#close</tt>): the one of its own when no +http_client+ was given,
    # and the one that adds the configured +user-agent+. A given connection is the caller's and
    # stays as it is. A closed receiver cannot start again; #run closes it when its block ends.
    # Calling it again has no effect.
    def close
      @lifecycle.synchronize do
        stop_transmitters
      ensure
        close_clients unless @closed
      end
      nil
    end

    # Starts the receiver, gives it to the block and closes it (#close) when the block returns or
    # raises: the <tt>async with receiver:</tt> of the Python port. Returns what the block
    # returns.
    #
    #   receiver.run { server.run }
    def run
      raise ArgumentError, "run needs a block, use #start and #stop without one" unless block_given?

      start
      begin
        yield self
      ensure
        close
      end
    end

    # The health of the receiver as of now (a ReceiverHealth), from what it already knows; no
    # transmitter is called.
    def health
      transmitters = @transmitters.map(&:health)
      status = transmitters.reduce(HealthStatus::HEALTHY) { |worst, health| worst.worse(health.status) }
      description =
        if status.equal?(HealthStatus::HEALTHY)
          "In contact with the SSF transmitter(s)"
        elsif status.equal?(HealthStatus::UNHEALTHY)
          "An SSF transmitter cannot be polled or its stream cannot be used"
        else
          "No contact with an SSF transmitter yet"
        end
      ReceiverHealth.new(status: status, description: description, transmitters: transmitters)
    end

    def inspect
      "#<#{self.class.name} transmitters=#{@transmitters.map(&:to_s).inspect} started=#{started?} closed=#{closed?}>"
    end

    private

    # The connection the transmitters are called with. The ones the receiver made itself are its
    # to close; a given one is the caller's.
    def connect(http_client)
      @owned_clients = []
      if http_client.nil?
        http_client = Internal.default_http_client
        @owned_clients << http_client
      end
      user_agent = @config.http.user_agent.to_s.strip
      unless user_agent.empty?
        http_client = Internal.with_user_agent(http_client, user_agent)
        @owned_clients << http_client
      end
      @http_client = http_client
    end

    def build_processor(verifier, session_terminator, event_actions, handlers)
      dedup = @config.dedup
      revocation = @config.revocation
      processor = Processor.new(
        verifier, dedup_store: @jti_dedup_store,
                  options: ProcessorOptions.new(
                    metrics: @metrics, logger: @logger, stream_verifications: method(:stream_verification_of),
                    understood_subject_members: Internal.non_empty(@config.understood_subject_members),
                    critical_subject_members: method(:critical_subject_members_of),
                    subject_issuers: method(:subject_issuers_of),
                    # a handler may run longer than the lease: the claim is renewed meanwhile
                    claim_renewal: dedup.enabled ? dedup.lease / 3.0 : nil
                  )
      )
      if revocation.enabled
        processor.add_handler(
          TokenRevocationHandler.new(
            @token_revocation_store, session_event_types: Internal.non_empty(revocation.session_event_types),
                                     user_event_types: revocation.user_event_types, logger: @logger
          )
        )
      end
      add_event_action_handlers(processor, session_terminator, event_actions)
      processor.add_handler(*Array(handlers))
    end

    # Adds the handlers that do what +event-actions+ maps the event types to: the one for the
    # sessions, where the application gave a terminator, and the one for the actions of the
    # application and +log+.
    def add_event_action_handlers(processor, session_terminator, event_actions)
      section = "#{CONFIGURATION_SECTION}.event-actions"
      begin
        by_event_type = @config.resolved_event_actions
      rescue UnknownEventTypeError => e
        raise ConfigurationError, ["#{section}.#{e.event_type}: #{e.message}"]
      end
      by_name = event_actions.each_with_object({}) { |action, named| named[action.name] ||= action }
      known = (by_name.keys + EventAction::SESSION_ACTIONS + [EventAction::LOG]).uniq.sort
      by_name[EventAction::LOG] ||= LoggingEventAction.new(logger: @logger)
      # an action of the application under the name of one for sessions replaces it
      event_types_of = lambda do |name|
        by_name.key?(name) ? [] : by_event_type.filter_map { |event_type, action| event_type if action == name }
      end

      ends_sessions = @config.session_termination.enabled && !session_terminator.nil?
      if ends_sessions
        processor.add_handler(
          SessionTerminationHandler.new(
            session_terminator, session_event_types: event_types_of.call(EventAction::TERMINATE_SESSION),
                                user_event_types: event_types_of.call(EventAction::LOGOUT_USER),
                                reauthentication_event_types: event_types_of.call(EventAction::REQUIRE_AUTHENTICATION),
                                logger: @logger
          )
        )
      end
      mapped = {}
      defaults = DEFAULT_EVENT_ACTIONS.transform_keys { |event_type| EventTypes.resolve(event_type) }
      by_event_type.each do |event_type, name|
        if by_name.key?(name)
          mapped[event_type] = by_name[name]
        elsif !known.include?(name)
          raise ConfigurationError, [
            "#{section}.#{EventTypes.alias_of(event_type)}: There is no action '#{name}'. Known are " \
            "#{known.join(", ")}; an application adds one with Receiver.new(event_actions: ...)"
          ]
        elsif !ends_sessions && defaults[event_type] != name
          # not for the defaults, which every application has: for what the configuration says
          # itself
          @logger.warn do
            "#{section} maps #{EventTypes.alias_of(event_type)} to '#{name}', which is an action for the " \
              "sessions of an application that gave the receiver a session terminator: there is none here, so " \
              "the action is not applied. What other handlers do with the event is not changed by this. Map it " \
              "to 'log', to an action of the application, or to 'ignore'"
          end
        end
      end
      processor.add_handler(EventActionHandler.new(mapped)) unless mapped.empty?
    end

    # Builds the transmitters into @transmitters and @by_issuer and returns the verifier of each
    # by its issuer.
    def build_transmitters(customizers)
      assembly = Internal::TransmitterAssembly.new(
        config: @config, client: @http_client, processor: @processor, acks: @poll_ack_store, clock: @clock,
        metrics: @metrics, logger: @logger, assertions: @assertions
      )
      all = @config.all_transmitters
      section = "#{CONFIGURATION_SECTION}.transmitters"
      @config.transmitter_names.each_with_object({}) do |name, verifiers|
        transmitter = assembly.build(name, all[name])
        customizers.each { |customize| customize.call(transmitter) }
        if @by_issuer.key?(transmitter.issuer)
          raise ConfigurationError, ["#{section}: two transmitters have the issuer #{transmitter.issuer}"]
        end
        if transmitter.verifier.nil?
          raise ConfigurationError, ["#{section}: the transmitter #{transmitter.name} has no verifier"]
        end

        # what the configuration and the application demand holds for the verifier the
        # transmitter has in the end, whoever made it
        transmitter.verifier = EasySsf.apply_policies(
          transmitter.verifier, Internal.max_age_policies(all[name], @clock) + @policies
        )

        @transmitters << transmitter
        @by_issuer[transmitter.issuer] = transmitter
        verifiers[transmitter.issuer] = transmitter.verifier
      end
    end

    def critical_subject_members_of(issuer)
      transmitter = @by_issuer[issuer]
      transmitter.nil? ? [] : transmitter.critical_subject_members
    end

    def subject_issuers_of(issuer)
      transmitter = @by_issuer[issuer]
      transmitter.nil? ? [] : transmitter.subject_issuers
    end

    def stream_verification_of(issuer)
      @by_issuer[issuer]&.verification&.method(:check)
    end

    def push_authorization_header_of(issuer)
      @by_issuer[issuer]&.push_authorization_header
    end

    # Asks the stores that cannot keep every issuer about the issuer of every transmitter
    # (StorableIssuerChecker): better said when the receiver starts than with the first SET.
    def require_storable_issuers
      failures = []
      [@jti_dedup_store, @poll_ack_store].each do |store|
        next unless store.respond_to?(:require_storable_issuer)

        @transmitters.each do |transmitter|
          store.require_storable_issuer(transmitter.issuer)
        rescue StandardError => e
          # by its name: the message of a store does not quote the issuer either
          failures << "#{CONFIGURATION_SECTION}, transmitter '#{transmitter.name}': #{e.message}"
        end
      end
      raise ConfigurationError, failures unless failures.empty?
    end

    # with the lifecycle lock held
    def start_transmitters
      require_storable_issuers
      started = []
      begin
        @transmitters.each do |transmitter|
          transmitter.start
          started << transmitter
        end
      ensure
        # the transmitters started so far would keep running, unreachable for a stop, and the
        # next start would do nothing: roll back to the state before the call, the failed one
        # included, as its registrar may run although its poller did not start
        roll_back(started.size) if started.size < @transmitters.size
      end
      names = started.map(&:to_s)
      @logger.info { "SSF receiver started with #{names.size} transmitter(s): #{names.join(", ")}" }
    end

    def roll_back(started)
      @transmitters.first(started + 1).reverse_each do |transmitter|
        transmitter.stop
      rescue StandardError => e # the failure of the start is the one to raise
        @logger.warn do
          "Could not stop the transmitter #{transmitter} after the receiver failed to start: " \
            "#{Uris.reason_of(e)} " \
            "transmitter=#{transmitter.issuer}"
        end
      end
    end

    # with the lifecycle lock held
    def stop_transmitters
      return unless @started

      @started = false
      failure = nil
      @transmitters.each do |transmitter|
        transmitter.stop
      rescue StandardError => e
        @logger.error do
          "Could not stop the transmitter #{transmitter}: #{Uris.reason_of(e)} " \
            "transmitter=#{transmitter.issuer}"
        end
        failure ||= e
      end
      raise failure unless failure.nil?
    end

    # with the lifecycle lock held
    def close_clients
      @closed = true
      failure = nil
      @owned_clients.reverse_each do |client|
        client.close
      rescue StandardError => e # every connection is closed, the first failure is raised
        @logger.error { "Could not close the HTTP client of the receiver: #{Uris.reason_of(e)}" }
        failure ||= e
      end
      raise failure unless failure.nil?
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # The policy for the age of a SET the configuration of a transmitter asks for, none if it
    # limits nothing. Made anew it is equal to the one made before, which is how a verifier is
    # not given it twice.
    def self.max_age_policies(config, clock)
      validation = config.set_validation
      policy = MaxAgePolicy.of_names(
        validation.max_age.positive? ? validation.max_age : nil, validation.event_max_age, clock: clock
      )
      policy.empty? ? [] : [policy]
    end
  end
end

# where the exceptions of the library are made, see EasySsf::Uris.reason_of
EasySsf::Uris.library_root(__dir__)
