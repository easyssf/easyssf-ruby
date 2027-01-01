# frozen_string_literal: true

require "logger"
require "openssl"

module EasySsf
  module Transmitting
    # Knows the receivers that are clients of one authorization server which is asked about
    # every access token (OAuth 2.0 Token Introspection, RFC 7662): a token may be opaque, and
    # one that was revoked is refused from then on. A ReceiverAuthenticator.
    #
    # - *The token has to be active* (RFC 7662, section 2.2), and not expired or not yet valid
    #   where the response says when (+exp+, +nbf+). A response that names an issuer has to name
    #   this one.
    # - *The client has to be one of a receiver*, read from +client_id+ of the response, or the
    #   claims that are set.
    # - *The token has to be for the transmitter*: the +aud+ of the response has to name the
    #   transmitter that is called, by its issuer, or the audience that is set. An authorization
    #   server that leaves +aud+ out of its response gets no receiver in.
    # - *The client got the token for itself* (+client_credentials_only+), and presents it as
    #   its holder where it is bound to a certificate or a key
    #   (OAuth2.presented_by_its_holder?).
    #
    # *Which tokens are shown to the authorization server.* Introspection hands the token to the
    # authorization server, and a token of another one is none of its business (RFC 7662,
    # section 4). A JWT says who issued it and is shown only to that issuer; an opaque token
    # says nothing and is shown.
    #
    # *Every request is a call* to the authorization server unless answers are kept
    # (+cache_duration+): an active token is then not asked about again for that long, and a
    # token that was revoked is accepted for that long at most.
    #
    # A fault of the call refuses the token: nobody is let in on an answer that did not come.
    # Safe for concurrent use.
    class IntrospectionAuthenticator
      include ReceiverAuthenticator

      MAX_TOKEN_SIZE = 16 * 1024
      # Answers kept at most; more than that is a flood of tokens, not receivers.
      MAX_CACHED = 10_000
      private_constant :MAX_TOKEN_SIZE, :MAX_CACHED

      # +issuer+ is the issuer of the authorization server, what +iss+ of its tokens is;
      # +receivers+ the names of the receivers, by the identifier of the client each of them is
      # at that authorization server; +introspector+ asks the authorization server, a
      # TokenIntrospector such as HttpTokenIntrospector.
      #
      # +audience+:: the +aud+ a token must have; the issuer of the transmitter that is called
      #              if +nil+.
      # +client_id_claims+:: the claims the client is read from, +client_id+ and +azp+.
      # +client_credentials_only+:: whether only a token of the client itself is accepted; with
      #                             +false+ a token a user got for the client makes that client
      #                             the receiver as well.
      # +client_token_claims+:: how a token shows that the client got it for itself, see
      #                         OAuth2.of_the_client?.
      # +cache_duration+:: for how long an answer is kept, in seconds; not at all by default.
      # +dpop_proof_verifier+:: verifies the DPoP proof of a request; without one a token that
      #                         is bound to a key is refused.
      # +clock+:: tells the time.
      # +logger+:: where a call that failed is logged.
      #
      # Raises ArgumentError for an empty issuer or a negative +cache_duration+.
      def initialize(issuer, receivers, introspector, audience: nil,
                     client_id_claims: OAuth2::DEFAULT_CLIENT_ID_CLAIMS, client_credentials_only: true,
                     client_token_claims: OAuth2::DEFAULT_CLIENT_TOKEN_CLAIMS, cache_duration: 0,
                     dpop_proof_verifier: nil, clock: nil, logger: nil)
        raise ArgumentError, "issuer must not be empty" if Claims.blank?(issuer)
        raise ArgumentError, "cache_duration must not be negative" if cache_duration.negative?

        @issuer = issuer
        @receivers = receivers.to_h.dup.freeze
        @introspector = introspector
        @audience = Claims.blank?(audience) ? nil : audience
        @client_id_claims = client_id_claims.to_a.dup.freeze
        @client_credentials_only = client_credentials_only
        @client_token_claims = client_token_claims.to_h.dup.freeze
        @cache_duration = cache_duration
        @dpop_proof_verifier = dpop_proof_verifier
        @clock = clock || -> { Time.now.utc }
        @logger = logger || Logger.new($stderr, level: Logger::WARN)
        @lock = Mutex.new
        @cache = {}
      end

      # Implements ReceiverAuthenticator.
      def authenticate(issuer, request)
        scheme, token = request.credentials
        return nil if token.nil? || token.bytesize > MAX_TOKEN_SIZE

        named = unverified_issuer(token)
        # a token of another authorization server is none of this one's business
        return nil unless named.nil? || named == @issuer

        claims = active_claims(token)
        raise InvalidTokenError, "the token is not active at the authorization server" if claims.nil?

        client_id = OAuth2.client_id_of(claims, @client_id_claims)
        return nil if client_id.nil? || !@receivers.key?(client_id)
        unless Claims.audiences(claims["aud"]).include?(@audience || issuer)
          raise InvalidTokenError, "the token is for another audience"
        end
        if @client_credentials_only && !OAuth2.of_the_client?(claims, client_id, @client_token_claims)
          raise InvalidTokenError, "the token was not issued to the client itself"
        end
        unless OAuth2.presented_by_its_holder?(token, claims["cnf"], scheme == "dpop", request, @dpop_proof_verifier)
          raise InvalidTokenError, "the token is not presented by its holder"
        end

        AuthenticatedReceiver.new(name: @receivers[client_id], access: OAuth2.access_of(claims))
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} issuer=#{Uris.for_message(@issuer).inspect}>"
      end

      private

      # What the authorization server says of the token if it is a good one of it, from the
      # answers that are kept or by asking; +nil+ otherwise.
      def active_claims(token)
        now = @clock.call
        cached = @cache_duration.positive?
        # not the token, which nothing here has to hold longer than its request
        key = cached ? OpenSSL::Digest::SHA256.hexdigest(token) : nil
        if cached
          answer = @lock.synchronize { @cache[key] }
          return answer[0] if !answer.nil? && now < answer[1]
        end
        claims = asked(token)
        expires_at = good_until(claims, now)
        return nil if expires_at == false

        keep(key, claims, expires_at, now) if cached
        claims
      end

      def asked(token)
        @introspector.call(token)
      rescue StandardError => e
        @logger.warn do
          "Could not introspect an access token at #{Uris.for_message(@issuer)}: #{Uris.reason_of(e)}"
        end
        nil
      end

      # When the token expires as the response says, +nil+ if it does not say; +false+ for a
      # response that does not say that the token is a good one.
      def good_until(claims, now)
        # RFC 7662, section 2.2: active is a boolean, and the one member that is required
        return false unless claims.is_a?(Hash) && claims["active"] == true

        expires_at = instant(claims["exp"])
        not_before = instant(claims["nbf"])
        return false if claims.key?("exp") && (expires_at.nil? || now >= expires_at)
        return false if claims.key?("nbf") && (not_before.nil? || now < not_before)
        return false unless claims["iss"].nil? || claims["iss"] == @issuer

        expires_at
      end

      def keep(key, claims, expires_at, now)
        kept_until = now + @cache_duration
        kept_until = expires_at if !expires_at.nil? && expires_at < kept_until
        @lock.synchronize do
          if @cache.length >= MAX_CACHED
            @cache.select! { |_, value| now < value[1] }
            @cache.clear if @cache.length >= MAX_CACHED
          end
          @cache[key] = [claims, kept_until]
        end
      end

      # RFC 7662, section 2.2: seconds since the epoch, as in a JWT.
      def instant(seconds)
        value = Claims.as_int(seconds)
        value.nil? ? nil : Time.at(value).utc
      rescue RangeError, ArgumentError
        nil
      end

      # The +iss+ of a token that is a JWT, not verified; +nil+ for a token that is none, an
      # opaque one, or that names no issuer.
      def unverified_issuer(token)
        return nil unless token.count(".") == 2

        issuer = Internal.jwt_segment(token, 1)&.fetch("iss", nil)
        issuer.is_a?(String) ? issuer : nil
      end
    end
  end
end
