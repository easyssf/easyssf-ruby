# frozen_string_literal: true

require "openssl"

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # The endpoints as a Rack application, to run with any Rack server or to mount in an
    # application of a framework; what Transmitting.rack_app returns. A request that is for no
    # transmitter is answered with 404. Rack is spoken, not required: the response is
    # <tt>[status, headers, body]</tt> with lowercase header names.
    #
    # The certificate a receiver presented in the TLS handshake, which an access token that is
    # bound to a certificate is checked against (RFC 8705, section 3), is taken from what the
    # server itself says: <tt>puma.peercert</tt> of Puma, or +SSL_CLIENT_CERT+ in PEM. Never
    # from a header of the request, which anyone can send; where a proxy ends TLS and hands the
    # certificate on in a header, say how to read it with +client_certificate+, and have the
    # proxy remove that header from what it takes in.
    class RackApp
      # +endpoints+ is the Endpoints object to serve. +client_certificate+ is called with the
      # +env+ of a request and returns the certificate of its caller, an
      # OpenSSL::X509::Certificate, PEM or DER, or +nil+; what the server says if +nil+.
      def initialize(endpoints, client_certificate: nil)
        @endpoints = endpoints
        @client_certificate = client_certificate
        freeze
      end

      # Answers a Rack request.
      def call(env)
        response = @endpoints.handle(
          EndpointRequest.new(http_method: env["REQUEST_METHOD"], url: url_of(env), headers: headers_of(env),
                              body: body_of(env), client_certificate: certificate_of(env))
        )
        headers = response.headers.transform_keys(&:downcase)
        body = env["REQUEST_METHOD"] == "HEAD" ? "" : response.body
        headers["content-length"] = response.body.bytesize.to_s unless [204, 304].include?(response.status)
        [response.status, headers, [body]]
      end

      private

      def url_of(env)
        host = env["HTTP_HOST"] || "#{env["SERVER_NAME"]}:#{env["SERVER_PORT"]}"
        url = "#{env["rack.url_scheme"] || "http"}://#{host}#{env["SCRIPT_NAME"]}#{env["PATH_INFO"]}"
        Claims.blank?(env["QUERY_STRING"]) ? url : "#{url}?#{env["QUERY_STRING"]}"
      end

      def headers_of(env)
        headers = env.select { |name, _| name.start_with?("HTTP_") }
                     .to_h { |name, value| [name.delete_prefix("HTTP_").tr("_", "-").downcase, value] }
        headers["content-type"] = env["CONTENT_TYPE"] unless env["CONTENT_TYPE"].nil?
        headers
      end

      # The certificate of the caller in DER, +nil+ if there is none that can be read.
      def certificate_of(env)
        certificate = @client_certificate&.call(env)
        certificate = env["puma.peercert"] || env["SSL_CLIENT_CERT"] if @client_certificate.nil?
        return nil if certificate.nil? || (certificate.respond_to?(:empty?) && certificate.empty?)
        return certificate.to_der if certificate.respond_to?(:to_der)

        OpenSSL::X509::Certificate.new(certificate).to_der
      rescue OpenSSL::OpenSSLError, TypeError
        nil
      end

      # One byte more than the limit is enough to know that the request is too large.
      def body_of(env)
        env["rack.input"]&.read(Endpoints::MAX_REQUEST_SIZE + 1).to_s
      end
    end

    # The endpoints as a Rack application, see RackApp.
    def self.rack_app(endpoints, client_certificate: nil)
      RackApp.new(endpoints, client_certificate: client_certificate)
    end
  end
end
