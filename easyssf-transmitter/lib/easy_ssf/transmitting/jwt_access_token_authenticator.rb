# frozen_string_literal: true

require "jwt"

module EasySsf
  module Transmitting
    # Knows receivers by a JWT access token of an authorization server (RFC 9068): typed
    # +at+jwt+, signed with a key of the server, issued by it, for this transmitter as audience,
    # and not expired, with +exp+ required. The receiver is the client the token was issued to
    # (+client_id+), under the name +receivers+ gives it, and its access follows the scopes
    # +ssf.manage+ and +ssf.read+ (CAEP Interoperability Profile 1.0, section 2.7); a token with
    # neither may do nothing, which is answered with 403.
    #
    # A token that names its holder in +cnf+ is a token for that holder only: one that is bound
    # to a certificate (RFC 8705, section 3) is accepted from the caller that presented that
    # certificate in the TLS handshake (<tt>EndpointRequest#client_certificate</tt>), one that
    # is bound to a key (RFC 9449) with the +DPoP+ scheme and a proof the +dpop_proof_verifier+
    # accepts, and one that is bound in a way that cannot be checked here not at all. A JWT is
    # verified without asking its issuer: a token that was revoked is accepted until it expires;
    # IntrospectionAuthenticator asks.
    class JwtAccessTokenAuthenticator
      include ReceiverAuthenticator

      ACCESS_TOKEN_TYPES = %w[at+jwt application/at+jwt].freeze
      ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
      MAX_TOKEN_SIZE = 16 * 1024
      private_constant :ACCESS_TOKEN_TYPES, :ALGORITHMS, :MAX_TOKEN_SIZE

      # +issuer+ is the issuer of the authorization server, the +iss+ of its tokens. +keys+ are
      # its keys: a JWK Set as a Hash, or anything that responds to +call+ with whether to read
      # them anew and returns an Array of JWKs, such as AuthorizationServerKeys. +audience+ is
      # the +aud+ a token must have; the issuer of the transmitter that is called if +nil+.
      # +receivers+ gives the name of the receiver of each client id; the client id is the name
      # of a client if +nil+, and a client that is not listed is unknown if a Hash is given.
      # +clock_skew+ is how far the clocks may differ, in seconds; +client_id_claims+ the claims
      # the client is read from, +client_id+ (RFC 9068, section 2.2) and +azp+ by default;
      # +client_credentials_only+ whether only a token of the client itself is accepted (client
      # credentials grant): with +false+ a token a user got for the client, with the
      # authorization code grant for example, makes that client the receiver as well.
      # +client_token_claims+ is how a token shows that the client got it for itself: its +sub+
      # is the client by default (RFC 9068, section 2.2), see OAuth2.of_the_client?.
      # +dpop_proof_verifier+ verifies the DPoP proof of a request (a DpopProofVerifier);
      # without one, which is the default, a token that is bound to a key is refused. +clock+
      # tells the time.
      def initialize(issuer, keys, audience: nil, receivers: nil, clock_skew: 60,
                     client_id_claims: OAuth2::DEFAULT_CLIENT_ID_CLAIMS, client_credentials_only: true,
                     client_token_claims: nil, dpop_proof_verifier: nil, clock: nil)
        @issuer = issuer
        @static = keys.is_a?(Hash) ? Array(keys["keys"] || keys[:keys]).grep(Hash).freeze : nil
        @provider = keys.is_a?(Hash) ? nil : keys
        @audience = Claims.blank?(audience) ? nil : audience
        @receivers = receivers&.to_h
        @clock_skew = clock_skew
        @client_id_claims = client_id_claims.to_a.dup.freeze
        @client_credentials_only = client_credentials_only
        @client_token_claims = (client_token_claims || OAuth2::DEFAULT_CLIENT_TOKEN_CLAIMS).to_h.dup.freeze
        @dpop_proof_verifier = dpop_proof_verifier
        @clock = clock || -> { Time.now.utc }
        freeze
      end

      # Implements ReceiverAuthenticator.
      def authenticate(issuer, request)
        scheme, token = request.credentials
        return nil if token.nil? || token.count(".") != 2 || token.bytesize > MAX_TOKEN_SIZE

        header = Internal.jwt_segment(token, 0)
        return nil if header.nil?

        # RFC 9068, section 2.1: the type tells an access token from an ID token or a SET
        unless ACCESS_TOKEN_TYPES.include?(header["typ"].to_s.downcase)
          raise InvalidTokenError, "the token is not typed at+jwt"
        end

        algorithm = header["alg"]
        unless ALGORITHMS.include?(algorithm)
          raise InvalidTokenError, "the token is signed with an algorithm that is not accepted"
        end

        receiver = receiver_of(verified(token, algorithm, header["kid"]), issuer)
        return nil if receiver.nil?

        # RFC 8705, section 3 and RFC 9449, section 7.1: a token that names its holder is a
        # token for that holder only
        confirmation = Internal.jwt_segment(token, 1)["cnf"]
        unless OAuth2.presented_by_its_holder?(token, confirmation, scheme == "dpop", request, @dpop_proof_verifier)
          raise InvalidTokenError, "the token is not presented by its holder"
        end

        receiver
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} issuer=#{@issuer.inspect}>"
      end

      private

      def receiver_of(claims, issuer)
        raise InvalidTokenError, "the token is of another issuer" if claims["iss"] != @issuer
        unless Claims.audiences(claims["aud"]).include?(@audience || issuer)
          raise InvalidTokenError, "the token is for another audience"
        end

        check_times(claims)
        client_id = OAuth2.client_id_of(claims, @client_id_claims)
        raise InvalidTokenError, "the token names no client" if client_id.nil?

        name = @receivers.nil? ? client_id : @receivers[client_id]
        return nil if name.nil?
        if @client_credentials_only && !OAuth2.of_the_client?(claims, client_id, @client_token_claims)
          raise InvalidTokenError, "the token was not issued to the client itself"
        end

        AuthenticatedReceiver.new(name: name, access: OAuth2.access_of(claims))
      end

      def check_times(claims)
        now = @clock.call.to_i
        expires_at = Claims.as_int(claims["exp"])
        # RFC 9068, section 2.2: exp is required
        if expires_at.nil? || expires_at + @clock_skew <= now
          raise InvalidTokenError, "the token is expired or has no exp"
        end

        not_before = Claims.as_int(claims["nbf"])
        raise InvalidTokenError, "the token is not yet valid" if !not_before.nil? && not_before - @clock_skew > now
      end

      def keys(refresh)
        @static || Array(@provider.call(refresh))
      end

      # The claims of a token that one of the keys verifies.
      def verified(token, algorithm, kid)
        [false, true].each do |refresh|
          candidates = keys(refresh).select { |jwk| Claims.blank?(kid) || jwk["kid"] == kid }
          candidates.each do |jwk|
            JWT::EncodedToken.new(token).verify_signature!(algorithm: algorithm, key: JWT::JWK.new(jwk).verify_key)
            claims = Internal.jwt_segment(token, 1)
            return claims unless claims.nil?
          rescue JWT::DecodeError, JWT::JWKError, OpenSSL::OpenSSLError, ArgumentError
            next # a key of another type than the algorithm, or not this key
          end
          break if !candidates.empty? || !@static.nil?
        end
        raise InvalidTokenError, "the token is not signed with a key of the authorization server"
      end
    end
  end
end
