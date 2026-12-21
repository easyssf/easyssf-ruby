# frozen_string_literal: true

require "faraday"
require "openssl"
require "socket"

module EasySsf
  module Testing
    # Serves a TestTransmitter over TLS on a loopback port, see TestTransmitter#start_tls: for a
    # receiver that authenticates with its TLS client certificate (RFC 8705). The only part of
    # the test support that opens a socket: the in-process client has no handshake. The port of
    # +tls.py+ of the Python port and of +ssftest/tls.go+ of the Go port.
    #
    # The server accepts on a thread of its own and serves every connection on another; #close
    # ends them. Safe for concurrent use.
    class TlsServer
      MAX_HEAD = 64 * 1024
      REASONS = { 200 => "OK", 201 => "Created", 204 => "No Content", 400 => "Bad Request",
                  401 => "Unauthorized" }.freeze
      # What ends a connection: the client went away, or its handshake failed.
      GONE = [SystemCallError, IOError, OpenSSL::SSL::SSLError, ArgumentError].freeze
      private_constant :MAX_HEAD, :REASONS, :GONE

      # The identity of the server, the trust material of its clients; a TlsIdentity.
      attr_reader :identity
      # The loopback port the server listens on.
      attr_reader :port

      # Starts the server on a free port of <tt>127.0.0.1</tt>; TestTransmitter#start_tls calls
      # it. +identity+ is the TlsIdentity of the server, +trusted_clients+ the identities whose
      # certificates a client may present.
      def self.start(transmitter, identity, trusted_clients = [])
        new(transmitter, identity, trusted_clients)
      end

      def initialize(transmitter, identity, trusted_clients = [])
        @transmitter = transmitter
        @identity = identity
        @context = context_for(identity, trusted_clients)
        @mutex = Mutex.new
        @connections = {} # socket => thread
        @clients = []
        @closed = false
        @listener = TCPServer.new("127.0.0.1", 0)
        @port = @listener.addr[1]
        @acceptor = Thread.new { accept }
        @acceptor.name = "easyssf-test-tls"
        @acceptor.report_on_exception = false
      end

      # A <tt>Faraday::Connection</tt> that reaches the transmitter over TLS under its issuer,
      # trusts the certificate of the server and presents the certificate of +identity+ (a
      # TlsIdentity); none if +nil+. Every other host is refused, as with the in-process client.
      # Closed with the server.
      def client(identity = nil)
        host = @transmitter.host
        client = Faraday.new do |faraday|
          faraday.adapter TlsAdapter, host: host, port: @port, server: @identity, identity: identity
        end
        @mutex.synchronize { @clients << client }
        client
      end

      # Stops the server and closes its connections and the clients it handed out.
      def close
        connections, clients = @mutex.synchronize do
          return nil if @closed

          @closed = true
          [@connections.dup, @clients.dup]
        end
        clients.each(&:close)
        @listener.close
        @acceptor.join
        connections.each_key { |socket| close_quietly(socket) }
        connections.each_value { |thread| thread.join unless thread.equal?(Thread.current) }
        nil
      end

      # Whether #close was called.
      def closed?
        @mutex.synchronize { @closed }
      end

      def inspect
        "#<#{self.class.name} #{@transmitter.issuer} port=#{@port}>"
      end

      private

      def context_for(identity, trusted_clients)
        context = OpenSSL::SSL::SSLContext.new
        context.min_version = OpenSSL::SSL::TLS1_2_VERSION
        context.cert = identity.certificate
        context.key = identity.key
        # a certificate is asked for, not required; one that is not trusted fails the handshake
        context.verify_mode = OpenSSL::SSL::VERIFY_PEER
        store = OpenSSL::X509::Store.new
        Array(trusted_clients).flatten.each { |client| store.add_cert(client.certificate) }
        context.cert_store = store
        context
      end

      def accept
        loop do
          socket = @listener.accept
          thread = Thread.new(socket) { |accepted| serve(accepted) }
          thread.name = "easyssf-test-tls-connection"
          thread.report_on_exception = false
          registered = @mutex.synchronize do
            @connections[socket] = thread unless @closed
            !@closed
          end
          close_quietly(socket) unless registered
        end
      rescue IOError, SystemCallError
        nil # the listener was closed
      end

      # Serves the HTTP/1.1 requests of one connection through the handler of the transmitter.
      def serve(socket)
        tls = OpenSSL::SSL::SSLSocket.new(socket, @context)
        tls.sync_close = true
        tls.accept
        certificate = tls.peer_cert&.to_der
        loop do
          request, close = read_request(tls, certificate)
          break if request.nil?

          write_response(tls, Response.of(@transmitter.handle(request)))
          break if close
        end
      rescue *GONE, Faraday::Error
        nil # a held poll that was given up ends its connection
      ensure
        close_quietly(tls || socket)
        @mutex.synchronize { @connections.delete(socket) }
      end

      # The next request of the connection and whether the client asked to close it after; +nil+
      # when the client is done.
      def read_request(tls, certificate)
        head = tls.gets("\r\n\r\n", MAX_HEAD)
        return nil if head.nil? || !head.end_with?("\r\n\r\n")

        lines = head.split("\r\n")
        http_method, target, version = lines.first.to_s.split
        return nil if version.nil?

        headers = lines.drop(1).to_h do |line|
          name, _, value = line.partition(":")
          [name.strip, value.strip]
        end
        lookup = headers.transform_keys(&:downcase)
        length = Integer(lookup["content-length"] || "0", 10)
        body = length.positive? ? tls.read(length).to_s : ""
        # the issuer stays the one of the transmitter, whatever the port of the server
        url = "https://#{lookup["host"] || @transmitter.host}#{target}"
        context = certificate.nil? ? {} : { PEER_CERTIFICATE_EXTENSION => certificate }
        request = Request.new(http_method: http_method, url: url, headers: headers, body: body, context: context)
        [request, lookup["connection"].to_s.downcase == "close"]
      end

      def write_response(tls, response)
        content = response.body.is_a?(String) ? response.body.b : response.body.enum_for(:each).to_a.join.b
        out = ["HTTP/1.1 #{response.status} #{REASONS.fetch(response.status, "Status")}"]
        response.headers.each do |name, value|
          next if %w[content-length transfer-encoding connection].include?(name.to_s.downcase)

          out << "#{name}: #{value}"
        end
        out << "Content-Length: #{content.bytesize}"
        tls.write("#{out.join("\r\n")}\r\n\r\n".b + content)
        tls.flush
      end

      def close_quietly(socket)
        socket.close
      rescue *GONE
        nil
      end
    end
  end
end
