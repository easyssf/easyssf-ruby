# frozen_string_literal: true

require "openssl"

module EasySsf
  module Transmitting
    # What an access token says, and whether it is presented by its holder. A token that names
    # its holder in +cnf+ is a token for that holder only: bound to the certificate of a mutual
    # TLS handshake (RFC 8705, section 3) or to a key the caller proves to have with a DPoP
    # proof (RFC 9449). OAuth2.presented_by_its_holder? checks that for the authenticators,
    # DpopProofVerifier verifies a proof, and IntrospectionAuthenticator knows receivers by
    # tokens their authorization server is asked about (RFC 7662), opaque ones included. The
    # port of +oauth2+ of the Python port and of +AccessTokenSsfReceiverAuthenticator+ of the
    # Java proof of concept.
    module OAuth2
      # The claims the client of a token is read from, in this order: +client_id+ (RFC 9068,
      # section 2.2) or +azp+, as authorization servers do not agree on it.
      DEFAULT_CLIENT_ID_CLAIMS = %w[client_id azp].freeze
      # How a token shows that the client got it for itself: its +sub+ is the client (RFC 9068,
      # section 2.2).
      DEFAULT_CLIENT_TOKEN_CLAIMS = { "sub" => "{client_id}" }.freeze

      # RFC 8705, section 3.1.
      CERTIFICATE_THUMBPRINT = "x5t#S256"
      # RFC 9449, section 6.1.
      KEY_THUMBPRINT = "jkt"
      # The confirmation methods of the registry "JWT Confirmation Methods" (RFC 7800, section
      # 6.2) that cannot be checked here: a key or a reference to one (RFC 7800, sections 3.2 to
      # 3.5) and an OSCORE context (RFC 9203). A token that names one of them is bound in a way
      # that is not checked here, whatever else it names.
      OTHER_CONFIRMATION_METHODS = %w[jwk jwe kid jku osc].freeze
      private_constant :CERTIFICATE_THUMBPRINT, :KEY_THUMBPRINT, :OTHER_CONFIRMATION_METHODS

      class << self
        # The scopes of a token: +scope+ as one String (RFC 9068, section 2.2.3; RFC 7662,
        # section 2.2) or as an Array, or +scp+.
        def scopes_of(claims)
          %w[scope scp].each do |claim|
            value = claims[claim]
            return value.split if value.is_a?(String)
            return value.grep(String) if value.is_a?(Array)
          end
          []
        end

        # What the scopes of a token allow (CAEP Interoperability Profile 1.0, section 2.7):
        # everything with +ssf.manage+, reading with +ssf.read+, nothing (+nil+) with neither.
        def access_of(claims)
          scopes = scopes_of(claims)
          return ReceiverAccess::MANAGE if scopes.include?(ReceiverAccess::SCOPE_MANAGE)

          scopes.include?(ReceiverAccess::SCOPE_READ) ? ReceiverAccess::READ : nil
        end

        # The client a token was issued to, from the first of the claims that names one; +nil+
        # if none does.
        def client_id_of(claims, names = DEFAULT_CLIENT_ID_CLAIMS)
          names.each do |name|
            value = claims[name]
            return value if value.is_a?(String) && !value.strip.empty?
          end
          nil
        end

        # Whether the client got the token for itself (client credentials grant), which
        # authorization servers show in ways of their own: it is the client's own if one of the
        # given claims has the value that is expected of it, in which <tt>{client_id}</tt>
        # stands for the client and <tt>{client_id:lowercase}</tt> for the client in lower case.
        # Keycloak has <tt>preferred_username=service-account-{client_id:lowercase}</tt>.
        def of_the_client?(claims, client_id, expected = DEFAULT_CLIENT_TOKEN_CLAIMS)
          expected.any? do |claim, pattern|
            value = pattern.gsub("{client_id:lowercase}") { client_id.downcase }.gsub("{client_id}") { client_id }
            claims[claim.to_s] == value
          end
        end

        # Whether an access token is presented by whom it was issued to (RFC 8705, section 3 and
        # RFC 9449, section 7.1): a token that names its holder in +cnf+ is a token for that
        # holder only, and a token that names none is a bearer token.
        #
        # +token+ is the access token as it was sent; +confirmation+ its +cnf+ claim, +nil+ for a
        # token without one; +dpop+ whether it came with the +DPoP+ scheme, which is for tokens
        # that are bound to a key; +request+ the EndpointRequest it came with: its +DPoP+ header,
        # and the certificate its caller presented in the TLS handshake; +verifier+ verifies the
        # proof (a DpopProofVerifier), without one a token that is bound to a key is refused.
        def presented_by_its_holder?(token, confirmation, dpop, request, verifier = nil)
          # RFC 9449, section 7.1: the DPoP scheme is for tokens that are bound
          return !dpop if confirmation.nil?
          return false unless confirmation.is_a?(Hash) && !confirmation.empty?
          # bound in a way that cannot be checked here: by another confirmation method than the
          # two, or by none that is known. A member that is no confirmation method says nothing
          # of the holder and is left aside: Keycloak names what a jkt is for next to it
          # ("kc-jkt-type": "DPoP")
          return false if OTHER_CONFIRMATION_METHODS.any? { |method| confirmation.key?(method) }
          return false unless confirmation.key?(CERTIFICATE_THUMBPRINT) || confirmation.key?(KEY_THUMBPRINT)
          return false if confirmation.key?(CERTIFICATE_THUMBPRINT) &&
                          !certificate_of?(confirmation[CERTIFICATE_THUMBPRINT], request)
          return !dpop unless confirmation.key?(KEY_THUMBPRINT)

          key_thumbprint = confirmation[KEY_THUMBPRINT]
          return false unless dpop && key_thumbprint.is_a?(String) && !key_thumbprint.empty?

          proven?(token, key_thumbprint, request, verifier)
        end

        private

        def certificate_of?(thumbprint, request)
          certificate = request.client_certificate
          return false unless thumbprint.is_a?(String) && !certificate.nil? && !certificate.empty?

          Internal.same?(Internal.b64(OpenSSL::Digest::SHA256.digest(certificate)), thumbprint)
        end

        # RFC 9449, section 7.1 with section 4.3: the request has one proof, made for its method
        # and URL and for this token, not seen before, and signed with the key the token is
        # bound to.
        def proven?(token, key_thumbprint, request, verifier)
          proof = request.header("dpop").to_s
          return false if verifier.nil? || proof.strip.empty? || proof.include?(",")

          # without query and fragment, RFC 9449, section 4.2, and as it was sent
          target_uri = request.url[%r{\A[A-Za-z][A-Za-z0-9+.-]*://[^/?#]+[^?#]*}]
          return false if target_uri.nil?

          verified = verifier.verify(proof, request.http_method, target_uri, key_thumbprint: key_thumbprint)
          return false if verified.nil?

          # checked here, whatever the verifier made of the key it was given
          token_hash = Internal.b64(OpenSSL::Digest::SHA256.digest(token))
          hashed = verified.claims["ath"]
          Internal.same?(verified.key_thumbprint, key_thumbprint) && hashed.is_a?(String) &&
            Internal.same?(hashed, token_hash)
        end
      end
    end
  end

  # Private helpers of the transmitter, not API.
  module Internal
    # Base64url without padding.
    def self.b64(data)
      [data].pack("m0").tr("+/", "-_").delete("=")
    end

    # Whether two Strings are the same, compared in constant time: on digests, as the lengths
    # may differ.
    def self.same?(first, second)
      OpenSSL.secure_compare(OpenSSL::Digest::SHA256.digest(first.to_s), OpenSSL::Digest::SHA256.digest(second.to_s))
    end

    # A segment of a JWT in compact serialization as a JSON object, +nil+ if it is none.
    def self.jwt_segment(token, index)
      part = token.split(".", -1)[index].to_s
      return nil unless part.match?(/\A[A-Za-z0-9_-]+\z/)

      Claims.parse(part.tr("-_", "+/").unpack1("m").force_encoding(Encoding::UTF_8))
    rescue ArgumentError
      nil
    end
  end
end
