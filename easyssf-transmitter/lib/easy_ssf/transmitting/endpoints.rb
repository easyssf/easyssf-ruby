# frozen_string_literal: true

require "json"
require "logger"
require "uri"

module EasySsf
  module Transmitting
    # Maps HTTP requests onto the transmitters: #handle takes a request (an EndpointRequest) and
    # returns status, headers and body (an EndpointResponse); whatever serves HTTP hands it every
    # request below an issuer and the one for <tt>/.well-known/ssf-configuration</tt>.
    # Transmitting.rack_app does that for any Rack server. The port of
    # +SsfTransmitterEndpoints+ of the Java proof of concept.
    #
    # Below the issuer: <tt>/.well-known/ssf-configuration</tt> (before the path of the issuer)
    # the transmitter metadata, <tt>/jwks</tt> the JWK Set, <tt>/streams</tt> the stream
    # configuration (+POST+, +GET+, +PATCH+, +PUT+, +DELETE+), <tt>/status</tt> the stream
    # status (+GET+, +POST+), <tt>/subjects/add</tt> and <tt>/subjects/remove</tt> the subjects
    # of a stream, <tt>/verify</tt> a verification request, <tt>/poll/{stream_id}</tt> poll
    # delivery. The paths are the transmitter's to choose and are published in the metadata.
    #
    # A request goes to the transmitter whose issuer its URL is below; with several transmitters
    # under one path, the host decides.
    class Endpoints
      # The largest request body, in bytes; a larger one is answered with 413.
      MAX_REQUEST_SIZE = 256 * 1024
      WELL_KNOWN = "/.well-known/ssf-configuration"
      WELL_KNOWN_PATHS = [WELL_KNOWN, Settings::SSE_WELL_KNOWN_PATH].freeze
      private_constant :WELL_KNOWN, :WELL_KNOWN_PATHS

      # +transmitters+ is the Transmitter to serve, or several; +authenticator+ tells which
      # receiver is calling and what it may do, a ReceiverAuthenticator.
      #
      # +cors_enabled+ says whether the metadata and the JWK Set may be read from a page of
      # another origin with Cross-Origin Resource Sharing (Fetch Standard, "CORS protocol").
      # Both are public documents, and OpenID Connect Discovery 1.0, sections 3 and 4, and the
      # draft of SSF 1.1, section 7.2, recommend it, so that a client in a browser can read
      # them: they are answered with <tt>Access-Control-Allow-Origin: *</tt>, and a preflight
      # request for them is answered. The endpoints a receiver has to authenticate for never
      # permit it, whatever is set here.
      def initialize(transmitters, authenticator, cors_enabled: true, logger: nil)
        @cors_enabled = cors_enabled ? true : false
        # the longest path first, so that /t1/sub is not taken for a path below /t1
        @transmitters = Array(transmitters).sort_by { |transmitter| -path_of(transmitter.issuer).length }.freeze
        @authenticator = authenticator
        @logger = logger || Logger.new($stderr, level: Logger::WARN)
        freeze
      end

      # Whether a request to the URL is one for a transmitter.
      def handles?(url)
        !resolve(url).nil?
      end

      # Whether a request from a page of another origin to the URL is permitted: it is the
      # metadata or the JWK Set of a transmitter that is known, and +cors_enabled+ is not off.
      # For whatever serves HTTP and answers preflight requests itself.
      def permits_cross_origin?(url)
        return false unless @cors_enabled

        resolved = resolve(url)
        !resolved.nil? && [*WELL_KNOWN_PATHS, "/jwks"].include?(resolved[1])
      end

      # Answers a request.
      def handle(request)
        transmitter, path = resolve(request.url)
        return EndpointResponse.error(404, "not_found", "There is no such endpoint") if transmitter.nil?
        if request.body.bytesize > MAX_REQUEST_SIZE
          return EndpointResponse.error(413, ErrorCode::INVALID_REQUEST, "The request is too large")
        end
        return public_document(request) { transmitter.metadata } if path == WELL_KNOWN
        return public_document(request) { transmitter.sse_metadata } if path == Settings::SSE_WELL_KNOWN_PATH
        return public_document(request) { transmitter.jwks } if path == "/jwks"

        receiver = authenticated(transmitter, request)
        return receiver if receiver.is_a?(EndpointResponse)

        begin
          dispatch(transmitter, receiver, path, request)
        rescue StreamManagementError => e
          response = EndpointResponse.error(e.status, e.code, e.description)
          e.retry_after.nil? ? response : response.with_headers("Retry-After" => [1, e.retry_after.ceil].max.to_s)
        end
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} #{@transmitters.map(&:issuer).inspect}>"
      end

      private

      def path_of(url)
        url.to_s[%r{\A[^:/?#]+://[^/?#]*([^?#]*)}, 1].to_s
      end

      def authority_of(url)
        url.to_s[%r{\A[^:/?#]+://([^/?#]*)}, 1].to_s.downcase
      end

      # The transmitter a URL is for and the path of its endpoint, +nil+ if it is for none.
      def resolve(url)
        path = path_of(url)
        return nil if authority_of(url).empty?

        candidates = @transmitters.filter_map do |transmitter|
          issuer_path = path_of(transmitter.issuer)
          if path == WELL_KNOWN + issuer_path
            [transmitter, WELL_KNOWN]
          elsif path == Settings::SSE_WELL_KNOWN_PATH + issuer_path
            # a transmitter that does not speak the legacy profile has nothing of it
            [transmitter, Settings::SSE_WELL_KNOWN_PATH] if transmitter.settings.speaks_legacy_profile?
          elsif !path.start_with?("/.well-known/") && (issuer_path.empty? || path == issuer_path ||
                                                      path.start_with?("#{issuer_path}/"))
            [transmitter, path.delete_prefix(issuer_path)]
          end
        end
        return nil if candidates.empty?

        depth = candidates.map { |transmitter, _| path_of(transmitter.issuer).length }.max
        candidates = candidates.select do |transmitter, endpoint|
          path_of(transmitter.issuer).length == depth || WELL_KNOWN_PATHS.include?(endpoint)
        end
        same_host = candidates.find { |transmitter, _| authority_of(transmitter.issuer) == authority_of(url) }
        # one transmitter behind a proxy is reached under a host of the proxy's
        same_host || (candidates.length == 1 ? candidates.first : nil)
      end

      # The metadata or the JWK Set, which anyone may read, also a page of another origin unless
      # +cors_enabled+ is off: the response permits every origin, as it is the same for all and
      # no credentials are involved, and a preflight request (Fetch Standard, "CORS-preflight
      # request": +OPTIONS+ with +Origin+ and <tt>Access-Control-Request-Method</tt>) is
      # answered for +GET+, with the headers it asks for.
      def public_document(request)
        method = request.http_method
        document = lambda do
          %w[GET HEAD].include?(method) ? EndpointResponse.json(200, yield) : not_allowed("GET")
        end
        return document.call unless @cors_enabled

        if method == "OPTIONS" && !Claims.blank?(request.header("origin")) &&
           !Claims.blank?(request.header("access-control-request-method"))
          headers = { "Access-Control-Allow-Origin" => "*", "Access-Control-Allow-Methods" => "GET" }
          requested = request.header("access-control-request-headers")
          unless Claims.blank?(requested)
            headers["Access-Control-Allow-Headers"] = requested
            headers["Vary"] = "Access-Control-Request-Headers"
          end
          headers["Access-Control-Max-Age"] = "86400"
          return EndpointResponse.new(status: 204, headers: headers)
        end
        document.call.with_headers("Access-Control-Allow-Origin" => "*")
      end

      # The receiver of the request, or the response that refuses it.
      def authenticated(transmitter, request)
        begin
          receiver = @authenticator.authenticate(transmitter.issuer, request)
        rescue InvalidTokenError => e
          # the message is one of this library, for the log and not for the caller
          @logger.info { "Refused a request to #{transmitter.issuer}: #{e.message}" }
          return unauthorized(true)
        end
        # RFC 6750, section 3.1: a request that presented credentials is told the error code,
        # one without credentials is not
        return unauthorized(!Claims.blank?(request.header("authorization"))) if receiver.nil?

        # the most the receiver may do, whatever its credentials allow
        most = transmitter.receiver_registration(receiver.name)&.access
        return receiver if most.nil? || receiver.access.nil? || most.allows?(receiver.access)

        AuthenticatedReceiver.new(name: receiver.name, access: most)
      end

      def unauthorized(presented)
        challenge = presented ? 'Bearer error="invalid_token"' : "Bearer"
        EndpointResponse.new(status: 401, headers: { "WWW-Authenticate" => challenge })
      end

      def not_allowed(allow)
        EndpointResponse.new(status: 405, headers: { "Allow" => allow })
      end

      def dispatch(transmitter, receiver, path, request)
        read = receiver.access&.allows?(ReceiverAccess::READ) == true
        manage = receiver.access&.allows?(ReceiverAccess::MANAGE) == true
        case path
        when "/streams" then streams(transmitter, receiver.name, request, read, manage)
        when "/status" then status(transmitter, receiver.name, request, read, manage)
        when "/subjects/add", "/subjects/remove", "/verify"
          return not_allowed("POST") unless request.http_method == "POST"
          return forbidden unless manage

          subjects_or_verification(transmitter, receiver.name, path, body_of(request))
        else
          stream_id = path[%r{\A/poll/([^/]+)\z}, 1]
          return EndpointResponse.error(404, "not_found", "There is no such endpoint") if stream_id.nil?
          return not_allowed("POST") unless request.http_method == "POST"
          # the profile does not name the poll endpoint: it is open to READ
          return forbidden unless read

          EndpointResponse.json(200, transmitter.poll(receiver.name, stream_id, body_of(request, empty_ok: true)))
        end
      end

      def forbidden
        EndpointResponse.new(status: 403, headers: { "WWW-Authenticate" => 'Bearer error="insufficient_scope"' })
      end

      def streams(transmitter, name, request, read, manage)
        method = request.http_method
        stream_id = query_of(request)["stream_id"]
        if method == "GET"
          return forbidden unless read
          return EndpointResponse.json(200, transmitter.stream(name, stream_id).claims) unless stream_id.nil?

          return EndpointResponse.json(200, transmitter.streams(name).map(&:claims))
        end
        return not_allowed("GET, POST, PATCH, PUT, DELETE") unless %w[POST PATCH PUT DELETE].include?(method)
        return forbidden unless manage

        if method == "DELETE"
          transmitter.delete_stream(name, stream_id)
          return EndpointResponse.new(status: 204)
        end
        body = body_of(request)
        case method
        when "POST" then EndpointResponse.json(201, transmitter.create_stream(name, body).claims)
        when "PATCH" then EndpointResponse.json(200, transmitter.update_stream(name, body).claims)
        else EndpointResponse.json(200, transmitter.replace_stream(name, body).claims)
        end
      end

      def status(transmitter, name, request, read, manage)
        if request.http_method == "GET"
          return forbidden unless read

          return EndpointResponse.json(200, transmitter.status(name, query_of(request)["stream_id"]).claims)
        end
        return not_allowed("GET, POST") unless request.http_method == "POST"
        return forbidden unless manage

        EndpointResponse.json(200, transmitter.update_status(name, body_of(request)).claims)
      end

      def subjects_or_verification(transmitter, name, path, body)
        case path
        when "/verify"
          transmitter.request_verification(name, body)
          EndpointResponse.new(status: 204)
        when "/subjects/add"
          # SSF 1.0, section 8.1.3.2: 200 for a subject that was added
          transmitter.add_subject(name, body)
          EndpointResponse.new(status: 200)
        else
          # section 8.1.3.3: 204 for one that was removed
          transmitter.remove_subject(name, body)
          EndpointResponse.new(status: 204)
        end
      end

      def query_of(request)
        query = request.url[/\?([^#]*)/, 1]
        query.nil? ? {} : URI.decode_www_form(query).to_h
      rescue ArgumentError
        {}
      end

      def body_of(request, empty_ok: false)
        return {} if empty_ok && request.body.strip.empty?

        Claims.parse(request.body)
      rescue ArgumentError
        raise StreamManagementError.new(400, ErrorCode::INVALID_REQUEST, "The request must be a JSON object")
      end
    end
  end
end
