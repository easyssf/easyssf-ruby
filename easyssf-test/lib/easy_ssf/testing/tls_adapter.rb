# frozen_string_literal: true

require "faraday"
require "net/http"
require "openssl"

module EasySsf
  module Testing
    # A Faraday adapter that connects to a TlsServer on its loopback port for requests to the host
    # of the transmitter, with that host as the server name of the handshake, and refuses every
    # other host with a <tt>Faraday::ConnectionFailed</tt>. The counterpart of the +TlsTransport+
    # of the Python port; TlsServer#client builds a connection with it.
    #
    # Every request has a connection, and so a handshake, of its own. A handshake that fails is a
    # <tt>Faraday::SSLError</tt>, a connection the server ends a <tt>Faraday::ConnectionFailed</tt>
    # (with TLS 1.3 the server refuses the certificate of a client only after the handshake of the
    # client is done) and a response that does not arrive in time a <tt>Faraday::TimeoutError</tt>.
    # Redirects are not followed and <tt>request.options.on_data</tt> is not called: the body of
    # the response is a String.
    class TlsAdapter < Faraday::Adapter
      LOOPBACK = "127.0.0.1"
      private_constant :LOOPBACK

      # +host+ is the host of the transmitter's issuer, +port+ the loopback port of the server,
      # +server+ the TlsIdentity of the server, the only certificate that is trusted, and
      # +identity+ the TlsIdentity the client presents, +nil+ for none.
      def initialize(app = nil, host:, port:, server:, identity: nil)
        super(app)
        @host = host
        @port = port
        @store = OpenSSL::X509::Store.new
        @store.add_cert(server.certificate)
        @identity = identity
      end

      # Sends the request of the env to the server, over TLS.
      def call(env)
        super
        url = env.url
        unless url.scheme == "https" && url.host == @host && url.port == url.default_port
          raise Faraday::ConnectionFailed, "no route to #{url}, the test transmitter is #{@host}"
        end

        response = perform(env, url)
        save_response(env, response.code.to_i, response.body.to_s) do |headers|
          response.each_header { |name, value| headers[name] = value }
        end
        @app.call(env)
      end

      private

      def perform(env, url)
        request = Net::HTTPGenericRequest.new(env.method.to_s.upcase, !env.body.nil?, true, url.request_uri)
        env.request_headers.each { |name, value| request[name] = value }
        # the Host of the transmitter, whatever the port of the server
        request["Host"] = @host
        request["Connection"] = "close"
        body = env.body
        body = body.read if body.respond_to?(:read)
        connection(env).start { |http| http.request(request, body) }
      rescue OpenSSL::SSL::SSLError => e
        raise Faraday::SSLError, e
      rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout => e
        raise Faraday::TimeoutError, e
      rescue SystemCallError, IOError, Net::HTTPBadResponse, Net::ProtocolError => e
        raise Faraday::ConnectionFailed, e
      end

      # A connection to the loopback port that takes the server for the host of the transmitter:
      # the name of the handshake and the one the certificate is checked against.
      def connection(env)
        http = Net::HTTP.new(@host, @port, nil) # no proxy of the environment
        http.ipaddr = LOOPBACK
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.min_version = OpenSSL::SSL::TLS1_2_VERSION
        http.cert_store = @store
        unless @identity.nil?
          http.cert = @identity.certificate
          http.key = @identity.key
        end
        timeout = request_timeout(:read, env.request)
        http.read_timeout = timeout unless timeout.nil?
        open_timeout = request_timeout(:open, env.request)
        http.open_timeout = open_timeout unless open_timeout.nil?
        http.max_retries = 0
        http
      end
    end
  end
end
