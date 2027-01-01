# frozen_string_literal: true

require "jwt"
require "openssl"

module EasySsf
  module Testing
    # The +client_assertion_type+ of a client that authenticates with a JWT (RFC 7523, section 2.2).
    JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

    # The key of the +context+ of a Request under which the server that received it puts the
    # certificate the client presented in the TLS handshake, DER encoded. TlsServer does; a
    # request of the in-process client has none.
    PEER_CERTIFICATE_EXTENSION = "easyssf.testing.peer_certificate"

    # How the token endpoint of a TestTransmitter authenticates the client, and what it refused:
    # with its secret, a JWT it signed (+private_key_jwt+), a JWT of its platform or its TLS
    # client certificate. The transmitter owns one and calls it with its lock held; tests use the
    # methods of the transmitter. The port of +clientauth.py+ of the Python port and of
    # +ssftest/clientauth.go+ of the Go port, which port the client authentication of the
    # +TestTransmitter+ of the Java library.
    class ClientAuthentication
      # Unlike the Python port, no +EdDSA+: this port has no Ed25519 keys.
      ASSERTION_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
      # How far the clock of a client may be ahead, in seconds.
      CLOCK_SKEW = 60
      private_constant :ASSERTION_ALGORITHMS

      # Why clients were refused, in the order of the requests.
      attr_reader :failures

      # The certificate the client presented in the TLS handshake, DER encoded (a binary String);
      # +nil+ if none or if the request did not come over TLS.
      def self.peer_certificate(request)
        certificate = request.context[PEER_CERTIFICATE_EXTENSION] if request.context.is_a?(Hash)
        certificate.is_a?(String) ? certificate : nil
      end

      # +client_id+ is the client id of the client, +client_secret+ its secret, for the default
      # method.
      def initialize(client_id, client_secret)
        @client_id = client_id
        @client_secret = client_secret
        @method = :client_secret
        @keys = []
        @assertion_issuer = nil
        @assertion_subject = nil
        @certificate = nil
        # the certificate the access token was issued to (RFC 8705, section 3)
        @bound = nil
        @used_assertion_ids = {}
        @failures = []
      end

      # Asks for a JWT signed with one of the public JWKs of the client.
      def require_private_key_jwt(client_keys)
        @method = :private_key_jwt
        @keys = client_keys
        @bound = nil
      end

      # Asks for a JWT of the platform, signed with one of its public JWKs.
      def require_client_assertion(issuer, subject, issuer_keys)
        @method = :client_assertion
        @keys = issuer_keys
        @bound = nil
        @assertion_issuer = issuer
        @assertion_subject = subject
      end

      # Asks for the TLS client certificate, DER encoded.
      def require_client_certificate(certificate)
        @method = :tls_client_auth
        @certificate = certificate.b
      end

      # Asks for the client secret again, the default.
      def require_client_secret
        @method = :client_secret
        @bound = nil
      end

      # Authenticates the client of a token request: +request+ is the Request, +form+ its form
      # parameters. Returns why the client is refused, +nil+ if it is authenticated; a refusal is
      # added to #failures.
      def authenticate(request, form, token_url, issuer)
        failure = check(request, form, token_url, issuer)
        @failures << failure unless failure.nil?
        failure
      end

      # Binds the access token to the certificate it is issued to (RFC 8705, section 3), where the
      # client authenticates with one.
      def bind_access_token(request)
        @bound = @method == :tls_client_auth ? self.class.peer_certificate(request) : nil
      end

      # Whether the request presents the certificate the access token is bound to, +true+ if it
      # is bound to none. A refusal is added to #failures.
      def presents_bound_certificate?(request, endpoint)
        return true if @bound.nil? || self.class.peer_certificate(request) == @bound

        @failures << "The access token is bound to a certificate the client did not present at #{endpoint}"
        false
      end

      def inspect
        "#<#{self.class.name} #{@method}>"
      end

      private

      def check(request, form, token_url, issuer)
        case @method
        when :private_key_jwt
          verify_assertion(form, @client_id, @client_id, [token_url, issuer], once: true)
        when :client_assertion
          verify_assertion(form, @assertion_issuer, @assertion_subject, [token_url, issuer], once: false)
        when :tls_client_auth then check_certificate(request, form)
        else
          basic = basic_auth(request.headers["Authorization"])
          return nil if basic == [@client_id, @client_secret] ||
                        (form["client_id"] == @client_id && form["client_secret"] == @client_secret)

          "The client secret is missing or wrong"
        end
      end

      # RFC 8705, section 2: the certificate in the handshake, client_id in the request
      def check_certificate(request, form)
        presented = self.class.peer_certificate(request)
        return "The client presented no certificate" if presented.nil?
        return "The certificate #{subject_of(presented)} is not the one of the client" if presented != @certificate
        return "client_id is missing or wrong" if form["client_id"] != @client_id

        nil
      end

      # Verifies the assertion of a client that authenticates with a JWT (RFC 7523, section 3):
      # one it signed itself, +private_key_jwt+ (OpenID Connect Core 1.0, section 9), or one the
      # platform it runs on issued for it. +issuer+ and +subject+ are the expected +iss+ and
      # +sub+; +once+ says whether an assertion is taken only once, by its +jti+: the token of a
      # platform is presented until the platform replaces it.
      def verify_assertion(form, issuer, subject, accepted_audiences, once:)
        assertion = form["client_assertion"].to_s
        if form["client_assertion_type"] != JWT_BEARER || assertion.empty?
          return "client_assertion_type and client_assertion are required"
        end
        return "client_id is wrong" if form.key?("client_id") && form["client_id"] != @client_id

        begin
          header = Claims.parse(Keys.unb64(assertion.split(".", -1).first.to_s).force_encoding(Encoding::UTF_8))
        rescue ArgumentError
          # not the message of the parser: it quotes bytes that need not be text
          return "The client assertion cannot be read: it is not a JWS in compact serialization"
        end
        algorithm = header["alg"]
        unless ASSERTION_ALGORITHMS.include?(algorithm)
          return "The client assertion cannot be read: unexpected signature algorithm #{algorithm.inspect}"
        end
        if @keys.any? { |jwk| jwk.key?("x5t#S256") } && @keys.none? { |jwk| names_certificate?(jwk, header) }
          return "The client assertion does not name a certificate of the client in its x5t#S256 header"
        end
        unless signed_with_a_key?(assertion, algorithm, header)
          return "The client assertion is not signed with a key of #{once ? "the client" : issuer}"
        end

        begin
          claims = Testing.claims_of(assertion)
        rescue ArgumentError
          return "The client assertion cannot be read: its payload is not a JSON object"
        end
        check_claims(claims, issuer, subject, accepted_audiences, once)
      end

      def names_certificate?(jwk, header)
        jwk.key?("x5t#S256") && jwk["x5t#S256"] == header["x5t#S256"]
      end

      def signed_with_a_key?(assertion, algorithm, header)
        key_id = header["kid"]
        @keys.any? do |jwk|
          if jwk.key?("x5t#S256")
            # a certificate is found by its thumbprint alone, as Microsoft Entra ID does with the
            # x5t#S256 header (RFC 7515, section 4.1.8)
            next false unless names_certificate?(jwk, header)
          elsif !Claims.blank?(key_id) && !Claims.blank?(jwk["kid"]) && key_id != jwk["kid"]
            next false
          end

          key = JWT::JWK.new(jwk.except("x5t#S256")).verify_key
          JWT::EncodedToken.new(assertion).verify_signature!(algorithm: algorithm, key: key)
          true
        rescue JWT::DecodeError, JWT::JWKError, OpenSSL::OpenSSLError, ArgumentError
          # a key of another type than the algorithm of the assertion, or not this key
          false
        end
      end

      def check_claims(claims, issuer, subject, accepted_audiences, once)
        if Claims.string_member(claims, "iss") != issuer || Claims.string_member(claims, "sub") != subject
          return "iss and sub of the client assertion must be the client id" if once

          return "iss and sub of the client assertion must be #{issuer} and #{subject}"
        end
        unless Claims.audiences(claims["aud"]).intersect?(accepted_audiences)
          return "aud of the client assertion must be the token endpoint or the issuer"
        end

        expires_at = Claims.as_int(claims["exp"])
        return "The client assertion is expired" if expires_at.nil? || expires_at <= Time.now.to_i

        not_before = Claims.as_int(claims["nbf"])
        return "The client assertion is not yet valid" if !not_before.nil? && not_before > Time.now.to_i + CLOCK_SKEW
        return nil unless once

        jti = Claims.string_member(claims, "jti")
        return "The client assertion has no jti or was used before" if jti.nil? || @used_assertion_ids.key?(jti)

        @used_assertion_ids[jti] = true
        nil
      end

      def subject_of(certificate)
        OpenSSL::X509::Certificate.new(certificate).subject.to_s(OpenSSL::X509::Name::RFC2253)
      rescue OpenSSL::X509::CertificateError
        "presented"
      end

      def basic_auth(header)
        scheme, credentials = header.to_s.split(" ", 2)
        return nil unless scheme&.downcase == "basic"

        user, separator, password = credentials.to_s.strip.unpack1("m0").partition(":")
        separator.empty? ? nil : [user, password]
      rescue ArgumentError
        nil
      end
    end
  end
end
