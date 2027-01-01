# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A request to the transmitter, as whatever serves HTTP hands it over.
    #
    # +http_method+:: the HTTP method (+method+ in the other ports, which is Object#method here).
    # +url+:: the URL as the receiver called it, with scheme, host and query.
    # +headers+:: the headers, by their names in lower case.
    # +body+:: the body, a String.
    # +client_certificate+:: the certificate the receiver presented in the TLS handshake, in DER
    #                        (a binary String); +nil+ if it presented none or whatever serves
    #                        HTTP does not know. What an access token that is bound to a
    #                        certificate is checked against (RFC 8705, section 3).
    EndpointRequest = Data.define(:http_method, :url, :headers, :body, :client_certificate) do
      def initialize(http_method:, url:, headers: {}, body: "", client_certificate: nil)
        super(http_method: http_method.to_s.upcase, url: url,
              headers: headers.to_h { |name, value| [name.to_s.downcase, value.to_s] }.freeze, body: body.to_s,
              client_certificate: client_certificate)
      end

      # A header by its name in any case, +nil+ if absent.
      def header(name)
        headers[name.to_s.downcase]
      end

      # The token of the <tt>Authorization: Bearer</tt> header (RFC 6750, section 2.1), +nil+ if
      # the request has none.
      def bearer_token
        scheme, _, token = header("authorization").to_s.strip.partition(" ")
        scheme.casecmp?("bearer") && !token.strip.empty? ? token.strip : nil
      end

      # The scheme, in lower case, and the token of an +Authorization+ header with the scheme
      # +Bearer+ (RFC 6750, section 2.1) or +DPoP+ (RFC 9449, section 7.1);
      # <tt>[nil, nil]</tt> for a request that has neither.
      def credentials
        scheme, _, token = header("authorization").to_s.strip.partition(" ")
        scheme = scheme.downcase
        %w[bearer dpop].include?(scheme) && !token.strip.empty? ? [scheme, token.strip] : [nil, nil]
      end

      # Without the query of the URL and the values of the headers: a receiver may have put a
      # token into the URL (RFC 6750, section 2.3), and has one in its headers.
      def inspect
        "#<#{self.class.name} #{http_method} #{Uris.for_message(url)} headers=#{headers.keys.sort.inspect} " \
          "body=(#{body.bytesize} bytes)>"
      end
    end
  end
end
