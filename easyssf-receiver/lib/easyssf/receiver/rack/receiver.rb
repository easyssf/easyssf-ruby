# frozen_string_literal: true

require "json"

module EasySsf
  # The configured Receiver on Rack: its push endpoint and its health as Rack applications, the
  # rejection of revoked access tokens for single routes, and its lifecycle. The counterpart of
  # +easyssf-receiver-fastapi+ of the Python port (+push_router_for+, +health_router+,
  # +revocation_dependency+, +receiver_lifespan+) and of the Rust +easyssf-receiver-axum+ crate.
  #
  #   # config.ru
  #   receiver = EasySsf::Rack.start(EasySsf::Receiver.new(config, handlers: [audit]))
  #   map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) } # POST /ssf/push
  #   map("/health") { run EasySsf::Rack.health_app(receiver) }                     # GET /health
  #   use EasySsf::Rack::RevocationMiddleware, store: receiver.token_revocation_store, extract: token_claims
  #   run MyApp
  module Rack
    # Where the push endpoint is mounted by default, <tt>easyssf.receiver.push.endpoint-path</tt>.
    DEFAULT_PUSH_PATH = "/ssf/push"
    # Where the health endpoint is usually mounted.
    DEFAULT_HEALTH_PATH = "/health"

    # The health of a Receiver as a Rack application: +GET+ (or +HEAD+) answers Receiver#health
    # as JSON (ReceiverHealth#to_mapping), 200 while the receiver is healthy or degraded (no
    # contact with a transmitter yet, the application starts without it), 503 when it is
    # unhealthy (a poll failed, a stream cannot be used); any other method is answered with 405.
    # No transmitter is called. The counterpart of +health_router+ of the Python port; the path
    # is where the application mounts it.
    #
    #   map("/health") { run EasySsf::Rack::HealthApp.new(receiver) }                 # config.ru
    #   mount EasySsf::Rack::HealthApp.new(receiver), at: "/health"                   # Rails routes
    #
    # Safe for concurrent use.
    class HealthApp
      HTTP_OK = 200
      METHOD_NOT_ALLOWED = 405
      HTTP_UNAVAILABLE = 503
      private_constant :HTTP_OK, :METHOD_NOT_ALLOWED, :HTTP_UNAVAILABLE

      # The receiver whose health is served.
      attr_reader :receiver

      # +receiver+ is the Receiver, or anything that responds to +health+ and returns a
      # ReceiverHealth.
      def initialize(receiver)
        raise ArgumentError, "a receiver responds to health, #{receiver.class.name} does not" unless
          receiver.respond_to?(:health)

        @receiver = receiver
      end

      # Answers a request: <tt>[status, headers, [body]]</tt> with lowercase header names.
      def call(env)
        method = env["REQUEST_METHOD"]
        unless %w[GET HEAD].include?(method)
          return [METHOD_NOT_ALLOWED, { "allow" => "GET, HEAD", "content-length" => "0" }, [""]]
        end

        current = @receiver.health
        status = current.status.equal?(HealthStatus::UNHEALTHY) ? HTTP_UNAVAILABLE : HTTP_OK
        content = JSON.generate(current.to_mapping)
        headers = { "content-type" => "application/json", "content-length" => content.bytesize.to_s }
        [status, headers, [method == "HEAD" ? "" : content]]
      end

      def inspect
        "#<#{self.class.name} #{@receiver.inspect}>"
      end
    end

    class << self
      # The push endpoint of a configured Receiver as a Rack application (a PushApp), to be
      # mounted at Receiver#push_endpoint_path (<tt>easyssf.receiver.push.endpoint-path</tt>,
      # <tt>/ssf/push</tt> by default); the one endpoint serves every configured transmitter, the
      # issuer of a SET tells which. The transmitter authenticates with its +Authorization+ header
      # and the SET with its signature, so the route belongs outside the authentication of the
      # application. The +push_router_for+ of the Python port.
      #
      #   map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) }      # config.ru
      #   mount EasySsf::Rack.push_app_for(receiver), at: receiver.push_endpoint_path        # Rails routes
      def push_app_for(receiver)
        path = receiver.push_endpoint_path
        receiver.logger.info { "Receiving SSF security events path=#{path}" }
        PushApp.new(receiver.push_handler)
      end

      # A Rack application serving the health of the Receiver, see HealthApp.
      def health_app(receiver)
        HealthApp.new(receiver)
      end

      # A guard for the routes that need it, where RevocationMiddleware guards the whole
      # application: a callable that is given the Rack +env+ and returns +nil+ for a request that
      # may pass, or the Rack response to answer it with: 401 Unauthorized with the
      # +www-authenticate+ challenge of REVOKED_WWW_AUTHENTICATE (RFC 6750, section 3.1) for a
      # revoked access token, 503 Service Unavailable when the store fails, as a store that
      # cannot answer must not let a revoked token through. The +revocation_dependency+ of the
      # Python port.
      #
      # +receiver_or_store+ is the Receiver (its Receiver#token_revocation_store is used) or a
      # TokenRevocationStore. +extract+ (or the block) reads the TokenClaims of the request from
      # the +env+, as left there by whatever validated the token; +nil+ for a request without a
      # token, which passes: whether anonymous requests are allowed is for the application to
      # decide. The guard does not validate tokens. +logger+ is the one of the receiver, or
      # EasySsf.logger.
      #
      #   reject_revoked = EasySsf::Rack.revocation_guard(receiver) { |env| env["myapp.token_claims"] }
      #   before("/api/*") { (response = reject_revoked.call(env)) && halt(*response) }  # Sinatra
      #
      # Raises ArgumentError without an extractor that responds to +call+.
      def revocation_guard(receiver_or_store, extract = nil, logger: nil, &block)
        raise ArgumentError, "revocation_guard takes extract or a block, not both" if !extract.nil? && !block.nil?

        extract = block if extract.nil?
        raise ArgumentError, "revocation_guard needs extract or a block that responds to call" unless
          extract.respond_to?(:call)

        of_receiver = receiver_or_store.respond_to?(:token_revocation_store)
        store = of_receiver ? receiver_or_store.token_revocation_store : receiver_or_store
        logger ||= receiver_or_store.logger if of_receiver
        # the guard is the middleware in front of an application that lets every request pass
        guard = RevocationMiddleware.new(PASS, store: store, extract: extract, logger: logger)
        lambda do |env|
          response = guard.call(env)
          response.equal?(PASSED) ? nil : response
        end
      end

      # Starts the Receiver with the process and closes it when the process exits: Rack has no
      # lifespan, so this is Receiver#start and an +at_exit+ that calls Receiver#close (the
      # acknowledgements the pollers owe are sent, streams configured for it are deleted). Returns
      # the receiver. The +receiver_lifespan+ of the Python port.
      #
      # The threads of the receiver do not survive +fork+, and the hook only runs in the process
      # that called +start+: with a forking server call it in the worker, after the fork, not in
      # the master and not in a preloaded +config.ru+.
      #
      #   # config.ru of a server that does not fork (Puma in single mode, Falcon, WEBrick)
      #   receiver = EasySsf::Rack.start(EasySsf::Receiver.new(config))
      #
      #   # config/puma.rb in cluster mode: the receiver may be built before the fork, it is
      #   # started in every worker (the hooks are before_worker_boot and before_worker_shutdown
      #   # from Puma 7 on)
      #   on_worker_boot { RECEIVER.start }
      #   on_worker_shutdown { RECEIVER.stop }
      #
      #   # config/initializers/easyssf.rb of a Rails application; with a forking server use the
      #   # hooks of the server instead of after_initialize
      #   Rails.application.config.after_initialize do
      #     Rails.application.config.x.ssf_receiver = EasySsf::Rack.start(EasySsf::Receiver.new(config))
      #   end
      #
      # A receiver that polls belongs into one process: started in every worker, every worker
      # polls the same stream, and a shared dedup store (+dedup_store+) is what keeps a SET from
      # being handled twice. A push receiver needs no #start at all unless it registers its
      # stream (<tt>stream.management</tt>, <tt>stream.id</tt>).
      #
      # +on_exit+ registers the hook, <tt>Kernel#at_exit</tt> by default: anything that responds
      # to +call+ and takes the hook as its block, for a server with a shutdown hook of its own.
      def start(receiver, on_exit: Kernel.method(:at_exit))
        receiver.start
        pid = Process.pid
        on_exit.call do
          next unless Process.pid == pid # a forked child has no threads of the receiver to stop

          begin
            receiver.close
          rescue StandardError => e
            receiver.logger.error { "Could not stop the SSF receiver: #{e.class.name}: #{e.message}" }
          end
        end
        receiver
      end
    end

    # What the application behind the guard of revocation_guard answers: the request may pass.
    PASSED = [200, {}.freeze, [].freeze].freeze
    PASS = ->(_env) { PASSED }
    private_constant :PASSED, :PASS
  end
end
