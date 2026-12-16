# frozen_string_literal: true

require "json"
require "uri"
require_relative "keys"
require_relative "transmitter/adapter"

module EasySsf
  module Testing
    # The audience of the SETs the transmitter signs by default.
    AUDIENCE = "https://receiver.example"
    # The client id the token endpoint accepts.
    CLIENT_ID = "receiver"
    # The client secret the token endpoint accepts.
    CLIENT_SECRET = "receiver-secret"
    # The access token the token endpoint issues until TestTransmitter#expire_access_tokens.
    ACCESS_TOKEN = "transmitter-access-token"
    # The +typ+ of a SET (RFC 8417, section 2.3), EasySsf::Signing::SECEVENT_JWT_TYPE.
    SECEVENT_JWT_TYPE = Signing::SECEVENT_JWT_TYPE
    # The +typ+ of a plain JWT (RFC 7519, section 5.1), EasySsf::Signing::JWT_TYPE.
    JWT_TYPE = Signing::JWT_TYPE

    # Where the transmitter publishes its metadata.
    class MetadataLocation < Enum
      # SSF 1.0, section 7.2: <tt>/.well-known/ssf-configuration</tt> followed by the path of the issuer.
      SSF = value("ssf")
      # <tt>/.well-known/ssf-configuration</tt> under the path of the issuer, as OpenID Connect
      # Discovery places its document and some transmitters do.
      OIDC_STYLE = value("oidc-style")
      # No metadata is published.
      NONE = value("none")

      # The location itself, or the one named by a String or Symbol (<tt>:ssf</tt>,
      # <tt>:oidc_style</tt>, <tt>:none</tt>).
      #
      # Raises ArgumentError for anything else.
      def self.of(value)
        value = value.to_s.tr("_", "-") if value.is_a?(Symbol)
        super
      end
    end

    # An error a polling receiver reported for a SET (the +setErrs+ member of a poll request,
    # RFC 8936, section 2.2): the +jti+ of the SET, the error +code+ and the +description+, each
    # +nil+ if the report lacks it.
    ReportedError = Data.define(:jti, :code, :description)

    # A minimal SSF transmitter / identity provider for the tests of a receiver: it publishes
    # transmitter metadata and a JWK Set, signs SETs and access tokens, issues access tokens for
    # the client credentials grant and offers stream management and a poll endpoint that behave
    # like the ones of Keycloak. It answers in-process: its #client is a
    # <tt>Faraday::Connection</tt> whose adapter (InProcessAdapter) routes requests for the
    # transmitter's host to #handle without a socket, and #rack mounts the same handler on a Rack
    # server when a real port is wanted. The port of +ssftest+ of the Go port.
    #
    #   transmitter = EasySsf::Testing::TestTransmitter.new
    #   subject = EasySsf::Subjects.complex_subject(
    #     user: EasySsf::Subjects.iss_sub(transmitter.issuer, "alice"), session: EasySsf::Subjects.opaque("session-1")
    #   )
    #   claims = transmitter.set_claims("CaepSessionRevoked", subject)
    #   claims["aud"] = "https://my-app.example"
    #   encoded_set = transmitter.sign_set(claims)
    #   # POST encoded_set to /ssf/push, or transmitter.queue_set(encoded_set) for a polling receiver
    #
    # Safe for concurrent use: the test thread turns the knobs and reads what the transmitter saw
    # while the threads of the receiver call it.
    class TestTransmitter
      REALM = "/realms/test"
      WELL_KNOWN_PATH = "/.well-known/ssf-configuration"
      JWKS_PATH = "/protocol/openid-connect/certs"
      TOKEN_PATH = "/protocol/openid-connect/token"
      POLL_PATH = "/ssf/poll"
      DEFAULT_MAX_EVENTS = 10
      CANCEL_CHECK_INTERVAL = 0.01
      JSON_HEADERS = { "Content-Type" => "application/json" }.freeze
      private_constant :REALM, :WELL_KNOWN_PATH, :JWKS_PATH, :TOKEN_PATH, :POLL_PATH, :DEFAULT_MAX_EVENTS,
                       :CANCEL_CHECK_INTERVAL, :JSON_HEADERS

      QueuedSet = Struct.new(:jti, :set)
      # A poll request whose response waits for a SET: the hold, the +maxEvents+ to answer with
      # and the count of releases when it arrived.
      PendingPoll = Data.define(:hold, :max_events, :released)
      private_constant :QueuedSet, :PendingPoll

      # A transmitter that publishes its metadata at the given location, or not at all; the
      # +WithMetadata+ of the Go port.
      def self.with_metadata(location, host: nil)
        new(location: location, host: host)
      end

      # +location+ is where the metadata is published (a MetadataLocation or its name), the SSF
      # location by default. +host+ is the host of the issuer, +transmitter.example+ by default;
      # give every transmitter of a test its own, as a receiver tells transmitters apart by issuer.
      def initialize(location: MetadataLocation::SSF, host: nil)
        @issuer = -"https://#{Claims.blank?(host) ? "transmitter.example" : host}#{REALM}"
        @key = Testing.shared_key
        @mutex = Mutex.new
        @polls_woken = ConditionVariable.new
        @released = 0
        @requests = 0
        @tokens = 0
        @user_agent = nil
        @documents = {}
        @client = nil
        clear
        publish_jwks(@key)
        publish_metadata(location)
      end

      # -- the in-process client ---------------------------------------------------------------------

      # The <tt>Faraday::Connection</tt> that calls the transmitter in-process,
      # EasySsf::Testing.client_for this transmitter, always the same one. Give it to the receiver
      # under test.
      def client
        @mutex.synchronize { @client ||= Testing.client_for(self) }
      end

      # -- what the transmitter is -------------------------------------------------------------------

      # The issuer of the transmitter: the +iss+ of every SET and the base of its endpoints.
      attr_reader :issuer

      # The SigningKey the transmitter signs with.
      attr_reader :key

      # Where the JWK Set is published.
      def jwks_url
        @issuer + JWKS_PATH
      end

      # The token endpoint.
      def token_url
        @issuer + TOKEN_PATH
      end

      # The poll endpoint.
      def poll_url
        @issuer + POLL_PATH
      end

      # The host of the issuer.
      def host
        URI.parse(@issuer).host
      end

      # The transmitter's key as an EasySsf::Signing::Signer, RS256, for SETs built with
      # EasySsf.new_set.
      def signer
        @key.signer("RS256")
      end

      # -- what the transmitter saw ------------------------------------------------------------------

      # How many HTTP requests the transmitter received so far.
      def requests
        @mutex.synchronize { @requests }
      end

      # How many token requests were answered with a token.
      def token_requests
        @mutex.synchronize { @tokens }
      end

      # How many poll requests were received.
      def poll_requests
        @mutex.synchronize { @polls }
      end

      # The body of the last poll request, empty if none was received.
      def last_poll_request
        @mutex.synchronize { @last_poll_request.dup }
      end

      # The +User-Agent+ of the most recent request, +nil+ if none.
      def last_user_agent
        @mutex.synchronize { @user_agent }
      end

      # The streams registered at the transmitter, a snapshot.
      def streams
        @mutex.synchronize { @streams.map(&:dup) }
      end

      # The +jti+ of every SET a polling receiver acknowledged, a snapshot.
      def acknowledged_sets
        @mutex.synchronize { @acknowledged.dup }
      end

      # The errors a polling receiver reported (ReportedError), a snapshot.
      def reported_errors
        @mutex.synchronize { @reported_errors.dup }
      end

      # The states of the verification requests received, a snapshot; +nil+ for a request without
      # state.
      def verification_requests
        @mutex.synchronize { @verification_requests.dup }
      end

      # The subjects added to streams, a snapshot; +nil+ where a request had no subject.
      def added_subjects
        @mutex.synchronize { @added_subjects.dup }
      end

      # The subjects removed from streams, a snapshot; +nil+ where a request had no subject.
      def removed_subjects
        @mutex.synchronize { @removed_subjects.dup }
      end

      # The number of SETs queued and not yet acknowledged.
      def queued_set_count
        @mutex.synchronize { @queued.length }
      end

      # -- knobs -------------------------------------------------------------------------------------

      # Makes the token, stream management and poll endpoints answer with 503 while +false+.
      # Published documents (the JWK Set, the metadata) are served regardless.
      def set_available(available) # rubocop:disable Naming/AccessorMethodName
        @mutex.synchronize { @available = available ? true : false }
        nil
      end

      # Makes the transmitter create streams with the given issuer instead of its own; +nil+ or
      # <tt>""</tt> restores its own.
      def set_stream_issuer(issuer) # rubocop:disable Naming/AccessorMethodName
        @mutex.synchronize { @stream_issuer = Claims.blank?(issuer) ? nil : issuer }
        nil
      end

      # How long, in seconds, a poll request without <tt>returnImmediately: true</tt> is held
      # while no SET is queued. Zero by default: the transmitter then answers at once, as if it
      # did not support long polling.
      def set_long_poll_hold(hold) # rubocop:disable Naming/AccessorMethodName
        @mutex.synchronize { @long_poll_hold = hold }
        nil
      end

      # Makes the access tokens issued so far invalid: requests with them are answered with 401
      # and the token endpoint issues another token.
      def expire_access_tokens
        @mutex.synchronize { @valid_access_token = "#{ACCESS_TOKEN}-#{EasySsf.new_jti}" }
        nil
      end

      # Makes the SET available at the poll endpoint, under its +jti+.
      #
      # Raises ArgumentError if it is not a JWS with a +jti+ claim; #queue_set_with_jti queues
      # anything.
      def queue_set(encoded_set)
        jti = Claims.string_member(Testing.claims_of(encoded_set), "jti")
        raise ArgumentError, "the SET has no jti, queue it with queue_set_with_jti" if jti.nil?

        queue_set_with_jti(jti, encoded_set)
      end

      # Makes the SET available at the poll endpoint under the given +jti+, replacing the one
      # queued under it. Wakes up the held poll requests.
      def queue_set_with_jti(jti, encoded_set)
        @mutex.synchronize do
          queued = @queued.find { |candidate| candidate.jti == jti }
          if queued.nil?
            @queued << QueuedSet.new(jti, encoded_set)
          else
            queued.set = encoded_set
          end
          @polls_woken.broadcast
        end
        nil
      end

      # Answers the poll requests that are held right now, with the SETs queued, as if their hold
      # had elapsed. For a test that stops a receiver whose HTTP client cannot give up a request
      # (see Request#cancelled?). Not in the other ports.
      def release_polls
        @mutex.synchronize do
          @released += 1
          @polls_woken.broadcast
        end
        nil
      end

      # Forgets streams, queued SETs and what the receiver reported, and restores the knobs. The
      # published documents and the request counter stay.
      def reset
        @mutex.synchronize do
          clear
          @polls_woken.broadcast
        end
        nil
      end

      # -- documents and streams ---------------------------------------------------------------------

      # Serves +body+ (JSON) at the given path of the issuer's host.
      def publish_document(path, body)
        @mutex.synchronize { @documents[path] = body }
        nil
      end

      # Stops serving the document at the path, so that requests for it are answered with 404.
      def remove_document(path)
        @mutex.synchronize { @documents.delete(path) }
        nil
      end

      # Serves the public keys as the JWK Set, replacing the one before. A key is a SigningKey, an
      # EasySsf::Signing::Signer (anything with a +public_jwk+) or a JWK (a Hash).
      def publish_jwks(*keys)
        jwks = keys.flatten.map { |key| key.respond_to?(:public_jwk) ? key.public_jwk : key }
        publish_document(REALM + JWKS_PATH, JSON.generate({ "keys" => jwks }))
      end

      # Serves the transmitter metadata at the given location (a MetadataLocation or its name),
      # removing it from the other.
      def publish_metadata(location)
        location = MetadataLocation.of(location)
        metadata = JSON.generate(
          {
            "issuer" => @issuer,
            "jwks_uri" => jwks_url,
            "spec_version" => SPEC_VERSION_1_0,
            "delivery_methods_supported" => [PUSH_URI, POLL_URI],
            "configuration_endpoint" => "#{@issuer}/ssf/streams",
            "status_endpoint" => "#{@issuer}/ssf/status",
            "add_subject_endpoint" => "#{@issuer}/ssf/subjects:add",
            "remove_subject_endpoint" => "#{@issuer}/ssf/subjects:remove",
            "verification_endpoint" => "#{@issuer}/ssf/verify"
          }
        )
        @mutex.synchronize do
          @documents.delete(WELL_KNOWN_PATH + REALM)
          @documents.delete(REALM + WELL_KNOWN_PATH)
          case location
          when MetadataLocation::SSF then @documents[WELL_KNOWN_PATH + REALM] = metadata
          when MetadataLocation::OIDC_STYLE then @documents[REALM + WELL_KNOWN_PATH] = metadata
          end
        end
        nil
      end

      # Registers a stream the way the transmitter does for a create request: assigns the
      # identifier, the audience and, for POLL delivery, the poll endpoint. +request+ is the
      # stream configuration, a Hash or an EasySsf::StreamConfiguration. Returns the stream as
      # registered (a Hash).
      def add_stream(request)
        request = request.claims if request.respond_to?(:claims)
        @mutex.synchronize { register_stream(request) }
      end

      # -- SETs and tokens ---------------------------------------------------------------------------

      # The claims of a valid SET with a single event whose payload has an +event_timestamp+.
      # +event_type+ is an alias such as +CaepSessionRevoked+ or an event type URI, +subject_id+
      # the +sub_id+ claim, left out if +nil+.
      def set_claims(event_type, subject_id = nil)
        set_claims_with_payload(event_type, subject_id, { "event_timestamp" => Time.now.to_i })
      end

      # The claims of a valid SET with a single event and the given payload (an empty object if
      # +nil+).
      def set_claims_with_payload(event_type, subject_id, payload)
        claims = {
          "iss" => @issuer,
          "jti" => EasySsf.new_jti,
          "iat" => Time.now.to_i,
          "aud" => AUDIENCE,
          "events" => { EventTypes.resolve(event_type) => payload.nil? ? {} : payload }
        }
        claims["sub_id"] = subject_id unless subject_id.nil?
        claims
      end

      # A valid, signed SET with a single event.
      def set(event_type, subject_id = nil)
        sign_set(set_claims(event_type, subject_id))
      end

      # Signs the claims as a SET: typed +secevent+jwt+, with the transmitter's key.
      def sign_set(claims)
        Testing.sign(@key, Signing::SECEVENT_JWT_TYPE, claims)
      end

      # An access token of the identity provider, as an OAuth client would present it: +iss+,
      # +sub+, +sid+, +iat+ (+issued_at+, a Time) and a five minute +exp+.
      def access_token_for(subject, session_id, issued_at)
        claims = {
          "iss" => @issuer,
          "sub" => subject,
          "sid" => session_id,
          "iat" => issued_at.to_i,
          "exp" => Time.now.to_i + 300
        }
        Testing.sign(@key, Signing::JWT_TYPE, claims)
      end

      # -- the HTTP handler --------------------------------------------------------------------------

      # Answers a Request with a Response: the documents, the token endpoint, the stream
      # management endpoints and the poll endpoint; the +ServeHTTP+ of the Go port. A held long
      # poll blocks the calling thread and returns when a SET is queued or the hold elapses.
      #
      # Raises <tt>Faraday::TimeoutError</tt> when a long poll is held for longer than the
      # +timeout+ of the request, and <tt>Faraday::ConnectionFailed</tt> when the caller gave the
      # request up meanwhile (Request#cancelled?, asked every 10 milliseconds): the
      # +ctx.Done()+ of the Go port.
      def handle(request)
        outcome = @mutex.synchronize { respond(request) }
        outcome.is_a?(PendingPoll) ? wait_for_set(outcome, request) : outcome
      end

      # A Rack application serving #handle, to mount on a Rack server when a real port is wanted:
      # <tt>Rack::Handler.get("puma").run(transmitter.rack, Port: 0)</tt>. The counterpart of the
      # +asgi+ application of the Python port.
      def rack
        lambda do |env|
          response = handle(rack_request(env))
          body = response.body.is_a?(String) ? response.body : response.body.enum_for(:each).to_a.join
          headers = response.headers.to_h { |name, value| [name.to_s.downcase, value.to_s] }
          # a response without content has no content-type for Rack::Lint
          headers.delete("content-type") if [204, 304].include?(response.status)
          [response.status, headers, [body]]
        end
      end

      def inspect
        "#<#{self.class.name} #{@issuer}>"
      end

      private

      # the state #reset forgets; called with the lock held, or from the constructor
      def clear
        @streams = []
        @queued = []
        @acknowledged = []
        @reported_errors = []
        @verification_requests = []
        @added_subjects = []
        @removed_subjects = []
        @polls = 0
        @last_poll_request = {}
        @long_poll_hold = 0
        @available = true
        @valid_access_token = ACCESS_TOKEN
        @stream_issuer = nil
      end

      def rack_request(env)
        host = env["HTTP_HOST"] || [env["SERVER_NAME"] || "localhost", env["SERVER_PORT"]].compact.join(":")
        url = "#{env["rack.url_scheme"] || "http"}://#{host}#{env["PATH_INFO"]}"
        url += "?#{env["QUERY_STRING"]}" unless Claims.blank?(env["QUERY_STRING"])
        headers = env.select { |name, _| name.start_with?("HTTP_") }
                     .to_h { |name, value| [name.delete_prefix("HTTP_").tr("_", "-"), value] }
        headers["Content-Type"] = env["CONTENT_TYPE"] if env["CONTENT_TYPE"]
        Request.new(http_method: env["REQUEST_METHOD"], url: url, headers: headers, body: env["rack.input"]&.read)
      end

      # with the lock held
      def respond(request)
        @requests += 1
        @user_agent = request.headers["User-Agent"]
        path = request.path
        document = @documents[path]
        return respond_with(200, document) unless document.nil?
        return respond_with(404) unless path.start_with?("#{REALM}/")

        endpoint = path.delete_prefix("#{REALM}/")
        return respond_with(503) unless @available
        # the token endpoint of Keycloak, and /token as the emulated authorization server of the
        # conformance suite has it next to the transmitter
        return handle_token(request) if [TOKEN_PATH.delete_prefix("/"), "token"].include?(endpoint)
        return respond_with(401) unless request.headers["Authorization"] == "Bearer #{@valid_access_token}"

        claims = claims_in(request.body)
        stream_id = request.params["stream_id"]
        stream_id = Claims.string_member(claims, "stream_id") if stream_id.nil? || stream_id.empty?
        respond_at(endpoint, request, stream_id, claims)
      end

      def respond_at(endpoint, request, stream_id, claims)
        case endpoint
        when "ssf/streams"
          handle_streams(request.http_method, stream_id, claims)
        when "ssf/status"
          status = Claims.string_member(claims, "status") || StreamStatusValue::ENABLED
          code = !stream_id.nil? && find_stream(stream_id) ? 200 : 404
          respond_json(code, { "stream_id" => stream_id, "status" => status })
        when "ssf/verify"
          @verification_requests << string_of(claims["state"])
          respond_with(204)
        when POLL_PATH.delete_prefix("/")
          poll(claims)
        when "ssf/subjects:add"
          @added_subjects << Claims.object_member(claims, "subject")
          respond_with(200)
        when "ssf/subjects:remove"
          @removed_subjects << Claims.object_member(claims, "subject")
          respond_with(204)
        else
          respond_with(404)
        end
      end

      def claims_in(body)
        return {} if Claims.blank?(body)

        Claims.parse(body)
      rescue ArgumentError
        {}
      end

      def handle_token(request)
        form = form_of(request.body)
        basic = basic_auth(request.headers["Authorization"])
        authenticated = basic == [CLIENT_ID, CLIENT_SECRET] ||
                        (form["client_id"] == CLIENT_ID && form["client_secret"] == CLIENT_SECRET)
        unless authenticated && form["grant_type"] == "client_credentials"
          return respond_json(401, { "error" => "invalid_client" })
        end

        @tokens += 1
        respond_json(200, { "access_token" => @valid_access_token, "token_type" => "Bearer", "expires_in" => 300 })
      end

      def form_of(body)
        URI.decode_www_form(body.dup.force_encoding(Encoding::UTF_8).scrub).reverse.to_h
      rescue ArgumentError
        {}
      end

      def basic_auth(header)
        scheme, credentials = header.to_s.split(" ", 2)
        return nil unless scheme&.downcase == "basic"

        user, separator, password = credentials.to_s.strip.unpack1("m0").partition(":")
        separator.empty? ? nil : [user, password]
      rescue ArgumentError
        nil
      end

      def handle_streams(method, stream_id, request)
        case method
        when "GET"
          return respond_json(200, @streams) if stream_id.nil?

          stream = find_stream(stream_id)
          stream.nil? ? respond_with(404) : respond_json(200, stream)
        when "POST"
          unless @streams.empty?
            return respond_json(
              409, { "error" => "stream_error", "error_description" => "Only one stream per receiver is allowed" }
            )
          end

          respond_json(201, register_stream(request))
        when "PATCH", "PUT"
          updated = find_stream(stream_id)
          return respond_with(404) if updated.nil?

          updated = updated.merge(request)
          remove_stream(stream_id)
          respond_json(200, register_stream(updated))
        when "DELETE"
          return respond_with(404) if find_stream(stream_id).nil?

          remove_stream(stream_id)
          respond_with(204)
        else
          respond_with(405)
        end
      end

      # with the lock held
      def register_stream(request)
        stream = request.dup
        stream["stream_id"] = EasySsf.new_jti if Claims.string_member(stream, "stream_id").nil?
        stream_id = stream["stream_id"]
        stream["iss"] = @stream_issuer || @issuer
        stream["aud"] = ["#{CLIENT_ID}/#{stream_id}"]
        requested = stream["events_requested"]
        stream["events_delivered"] = requested.is_a?(Array) ? requested.dup : []
        delivery = (Claims.object_member(stream, "delivery") || {}).dup
        delivery.delete("authorization_header")
        delivery["endpoint_url"] = poll_url if Claims.string_member(delivery, "method") == POLL_URI
        stream["delivery"] = delivery
        @streams << stream
        stream.dup
      end

      # with the lock held; a PendingPoll for a request that is to be held
      def poll(request)
        @polls += 1
        max_events = Claims.as_int(request["maxEvents"]) || DEFAULT_MAX_EVENTS
        return_immediately = request["returnImmediately"] == true
        @last_poll_request = request.dup
        Claims.strings(request["ack"]).each do |jti|
          @acknowledged << jti if dequeue(jti)
        end
        (Claims.object_member(request, "setErrs") || {}).each do |jti, reported|
          dequeue(jti)
          @reported_errors << ReportedError.new(
            jti, Claims.string_member(reported, "err"), Claims.string_member(reported, "description")
          )
        end
        # a long poll (returnImmediately false or absent, RFC 8936 section 2.5) is held until a SET
        # is queued, the hold time elapses or the receiver gives up
        if !return_immediately && max_events.positive? && @long_poll_hold.positive? && @queued.empty?
          return PendingPoll.new(@long_poll_hold, max_events, @released)
        end

        poll_response(max_events)
      end

      # with the lock held
      def poll_response(max_events)
        sets = @queued.first([max_events, 0].max).to_h { |queued| [queued.jti, queued.set] }
        respond_json(200, { "sets" => sets, "moreAvailable" => @queued.length > sets.length })
      end

      # Waits until a SET is queued, the hold elapses or the polls are released, and answers the
      # poll; gives up when the timeout of the request passes or the caller cancelled it. The lock
      # is not held while the caller is asked.
      def wait_for_set(pending, request)
        started = monotonic
        hold_ends = started + pending.hold
        gives_up = request.timeout.nil? ? nil : started + request.timeout
        asks_caller = request.context.is_a?(Hash) && !request.context.empty?
        loop do
          raise Faraday::ConnectionFailed, "the request was cancelled" if asks_caller && request.cancelled?

          @mutex.synchronize do
            now = monotonic
            return poll_response(pending.max_events) if !@queued.empty? || pending.released != @released
            raise Faraday::TimeoutError, "the request timed out while the poll was held" if gives_up && now >= gives_up
            return poll_response(pending.max_events) if now >= hold_ends

            wait = [hold_ends, gives_up].compact.min - now
            wait = [wait, CANCEL_CHECK_INTERVAL].min if asks_caller
            @polls_woken.wait(@mutex, wait)
          end
        end
      end

      # the SET that was queued under the jti, nil if none
      def dequeue(jti)
        index = @queued.index { |queued| queued.jti == jti }
        index.nil? ? nil : @queued.delete_at(index)
      end

      def find_stream(stream_id)
        @streams.find { |stream| Claims.string_member(stream, "stream_id") == stream_id }&.dup
      end

      def remove_stream(stream_id)
        @streams.reject! { |stream| Claims.string_member(stream, "stream_id") == stream_id }
      end

      def respond_with(status, body = "")
        Response.new(status, JSON_HEADERS, body)
      end

      def respond_json(status, body)
        respond_with(status, JSON.generate(body))
      end

      def string_of(value)
        return value if value.nil? || value.is_a?(String)

        JSON.generate(value)
      end

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
