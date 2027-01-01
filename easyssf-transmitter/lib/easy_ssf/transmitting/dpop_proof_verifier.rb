# frozen_string_literal: true

require "jwt"
require "openssl"
require "uri"

module EasySsf
  module Transmitting
    # Verifies a DPoP proof by the rules of RFC 9449, section 4.3. A proof is accepted if
    #
    # - it is a signed JWT of the type <tt>dpop+jwt</tt>;
    # - its algorithm is an RSA or EC signature, and no symmetric one or none;
    # - its header has the public key as +jwk+, an RSA key of 2048 bits or more or an EC key,
    #   without the private part, and its signature verifies with that key;
    # - it has +jti+, +htm+, +htu+ and +iat+;
    # - +htm+ is the method of the request and +htu+ its URL without query and fragment,
    #   compared as RFC 3986, section 6.2 normalizes them: scheme and host whatever their case,
    #   the default port named or not;
    # - it was made in the last minute, or as long as is set, and not in the future by more than
    #   that;
    # - it was not used before, as the DpopProofStore remembers.
    #
    # Whether the key is the one the access token is bound to (+cnf.jkt+) and whether the proof
    # is for that token (+ath+) is checked by OAuth2.presented_by_its_holder? from what this
    # returns. The transmitter gives out no nonce (RFC 9449, section 8), so a +nonce+ in a proof
    # is not looked at.
    class DpopProofVerifier
      # A proof is a small JWT with a key in its header; what is larger is none.
      MAX_PROOF_SIZE = 16 * 1024
      MIN_RSA_BITS = 2048
      PROOF_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
      PRIVATE_MEMBERS = %w[d p q dp dq qi oth k].freeze
      # The members of a public key its thumbprint is made of (RFC 7638, section 3.2).
      THUMBPRINT_MEMBERS = { "RSA" => %w[e kty n], "EC" => %w[crv kty x y] }.freeze
      private_constant :MAX_PROOF_SIZE, :MIN_RSA_BITS, :PROOF_ALGORITHMS, :PRIVATE_MEMBERS, :THUMBPRINT_MEMBERS

      # +proofs+ remembers the proofs that were used (a DpopProofStore), in memory by default;
      # +clock+ tells the time; +max_age+ is for how long a proof is accepted after it was made,
      # and how far in the future its +iat+ may be, as clocks differ, in seconds.
      #
      # Raises ArgumentError if +max_age+ is not positive.
      def initialize(proofs: nil, clock: nil, max_age: 60)
        raise ArgumentError, "max_age must be positive" unless max_age.positive?

        @clock = clock || -> { Time.now.utc }
        @proofs = proofs || InMemoryDpopProofStore.new(clock: @clock)
        @max_age = max_age
        freeze
      end

      # The proof (a DpopProof) if it is a good one for a request with that method to that URL,
      # +nil+ otherwise. +proof+ is the value of the +DPoP+ header, +method+ the HTTP method of
      # the request, +target_uri+ its URL without query and fragment. +key_thumbprint+ is the
      # key the token of the request is bound to, where it names one: a proof of another key is
      # refused before it is remembered, so that nobody fills the memory of proofs with proofs
      # of keys of their own.
      def verify(proof, method, target_uri, key_thumbprint: nil)
        return nil if Claims.blank?(proof) || proof.bytesize > MAX_PROOF_SIZE
        return nil if Claims.blank?(method) || Claims.blank?(target_uri)

        proof = proof.strip
        jwk, claims, thumbprint = signed(proof)
        return nil if jwk.nil?

        made = made_at(claims, method, target_uri)
        return nil if made.nil?
        return nil unless Claims.blank?(key_thumbprint) || Internal.same?(key_thumbprint, thumbprint)

        # last, so that only a proof that is good otherwise is remembered; until it is too old
        # to be accepted anyway
        first = @proofs.first_use?(proof_id(claims["jti"], thumbprint), made + @max_age + 1)
        first ? DpopProof.new(jwk: jwk, claims: claims, key_thumbprint: thumbprint) : nil
      end

      private

      # The key of the header, the claims and the thumbprint of the key of a proof whose
      # signature verifies with that key; +nil+ otherwise.
      def signed(proof)
        return nil unless proof.count(".") == 2

        header = Internal.jwt_segment(proof, 0)
        return nil if header.nil?

        algorithm = header["alg"]
        jwk = header["jwk"]
        return nil unless header["typ"] == "dpop+jwt" && PROOF_ALGORITHMS.include?(algorithm) && jwk.is_a?(Hash)
        return nil if PRIVATE_MEMBERS.any? { |member| jwk.key?(member) }

        members = THUMBPRINT_MEMBERS[jwk["kty"]]
        # RFC 9449, section 4.3, check 5 and 7: an asymmetric key, which an RSA or an EC key is
        return nil if members.nil? || !members.all? { |member| jwk[member].is_a?(String) }

        key = JWT::JWK.new(jwk).verify_key
        # NIST SP 800-131A: an RSA key of less than 2048 bits signs nothing any more
        return nil if key.is_a?(OpenSSL::PKey::RSA) && key.n.num_bits < MIN_RSA_BITS

        JWT::EncodedToken.new(proof).verify_signature!(algorithm: algorithm, key: key)
        claims = Internal.jwt_segment(proof, 1)
        return nil if claims.nil?

        # RFC 7638, section 3: the required members, in the order of their names, without spaces
        canonical = JSON.generate(members.to_h { |member| [member, jwk[member]] })
        [jwk, claims, Internal.b64(OpenSSL::Digest::SHA256.digest(canonical))]
      rescue JWT::DecodeError, JWT::JWKError, OpenSSL::OpenSSLError, ArgumentError, TypeError, NoMethodError
        nil
      end

      # When a proof was made, if it is one for the request and not too old; +nil+ otherwise.
      def made_at(claims, method, target_uri)
        jti = claims["jti"]
        seconds = Claims.as_int(claims["iat"])
        return nil unless jti.is_a?(String) && !jti.strip.empty? && !seconds.nil? && claims["htm"] == method
        return nil unless same_uri?(claims["htu"], target_uri)

        now = @clock.call
        made = Time.at(seconds).utc
        made < now - @max_age || made > now + @max_age ? nil : made
      rescue RangeError, ArgumentError
        nil
      end

      # RFC 9449, section 4.3, check 9, with the normalization of RFC 3986, section 6.2.2 and
      # 6.2.3: the query and the fragment are left out, scheme and host are compared whatever
      # their case, and the default port may be named or not.
      def same_uri?(htu, target_uri)
        return false unless htu.is_a?(String)

        first = normalized(htu)
        !first.nil? && first == normalized(target_uri)
      end

      def normalized(uri)
        parts = URI.parse(uri)
        return nil if parts.scheme.nil? || Claims.blank?(parts.host)

        # URI names the default port of a scheme where the URL names none
        [parts.scheme.downcase, parts.host.downcase, parts.port, parts.path.empty? ? "/" : parts.path]
      rescue URI::InvalidURIError
        nil
      end

      # What a proof is remembered by: its +jti+ with the key that signed it, as two clients may
      # come to the same +jti+. As a hash, which also keeps the store from holding what a client
      # sent as it is.
      def proof_id(jti, key_thumbprint)
        digest = OpenSSL::Digest.new("SHA256")
        [key_thumbprint, jti].each do |part|
          # with its length, so that no two lists of parts make the same input
          digest << "#{part.bytesize}:" << part
        end
        digest.hexdigest
      end
    end
  end
end
