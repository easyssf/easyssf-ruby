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
    # A token that names its holder in +cnf+ (RFC 8705, RFC 9449) is a token for that holder
    # only. This proof of concept checks neither a client certificate nor a DPoP proof, so such
    # a token is refused: it is never taken for a bearer token. A JWT is verified without asking
    # its issuer: a token that was revoked is accepted until it expires.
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
      # the client is read from; +client_credentials_only+ whether only a token of the client
      # itself is accepted (client credentials grant), whose +sub+ is the client (RFC 9068,
      # section 2.2); +clock+ tells the time.
      def initialize(issuer, keys, audience: nil, receivers: nil, clock_skew: 60,
                     client_id_claims: %w[client_id azp], client_credentials_only: true, clock: nil)
        @issuer = issuer
        @static = keys.is_a?(Hash) ? Array(keys["keys"] || keys[:keys]).grep(Hash).freeze : nil
        @provider = keys.is_a?(Hash) ? nil : keys
        @audience = Claims.blank?(audience) ? nil : audience
        @receivers = receivers&.to_h
        @clock_skew = clock_skew
        @client_id_claims = client_id_claims.to_a.dup.freeze
        @client_credentials_only = client_credentials_only
        @clock = clock || -> { Time.now.utc }
        freeze
      end

      # Implements ReceiverAuthenticator.
      def authenticate(issuer, request)
        token = request.bearer_token
        return nil if token.nil? || token.count(".") != 2 || token.bytesize > MAX_TOKEN_SIZE

        header = segment(token, 0)
        return nil if header.nil?

        # RFC 9068, section 2.1: the type tells an access token from an ID token or a SET
        unless ACCESS_TOKEN_TYPES.include?(header["typ"].to_s.downcase)
          raise InvalidTokenError, "the token is not typed at+jwt"
        end

        algorithm = header["alg"]
        unless ALGORITHMS.include?(algorithm)
          raise InvalidTokenError, "the token is signed with an algorithm that is not accepted"
        end

        receiver_of(verified(token, algorithm, header["kid"]), issuer)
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
        client_id = @client_id_claims.filter_map { |name| Claims.string_member(claims, name) }.first
        raise InvalidTokenError, "the token names no client" if client_id.nil?

        name = @receivers.nil? ? client_id : @receivers[client_id]
        return nil if name.nil?
        if @client_credentials_only && claims["sub"] != client_id
          raise InvalidTokenError, "the token was not issued to the client itself"
        end
        # RFC 8705, section 3 and RFC 9449, section 7.1: a token that names its holder is a
        # token for that holder only, and who holds it cannot be checked here
        raise InvalidTokenError, "the token is bound to its holder, which is not checked here" if claims.key?("cnf")

        AuthenticatedReceiver.new(name: name, access: ReceiverAccess.of_scopes(claims))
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
            claims = segment(token, 1)
            return claims unless claims.nil?
          rescue JWT::DecodeError, JWT::JWKError, OpenSSL::OpenSSLError, ArgumentError
            next # a key of another type than the algorithm, or not this key
          end
          break if !candidates.empty? || !@static.nil?
        end
        raise InvalidTokenError, "the token is not signed with a key of the authorization server"
      end

      # A segment of the token as a JSON object, +nil+ if it is none.
      def segment(token, index)
        part = token.split(".", -1)[index].to_s
        return nil unless part.match?(/\A[A-Za-z0-9_-]+\z/)

        Claims.parse(part.tr("-_", "+/").unpack1("m").force_encoding(Encoding::UTF_8))
      rescue ArgumentError
        nil
      end
    end
  end
end
