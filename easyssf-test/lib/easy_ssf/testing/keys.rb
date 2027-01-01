# frozen_string_literal: true

require "json"
require "openssl"

module EasySsf
  module Testing
    # Signing keys and signing helpers for tests: keys the receiver accepts, keys it must reject,
    # and JWSs signed with whatever a test needs, with no minimum key size and no algorithm check.
    # The methods are module functions of EasySsf::Testing (<tt>EasySsf::Testing.shared_key</tt>).
    module Keys
      SHARED_LOCK = Mutex.new
      DIGESTS = { "256" => "SHA256", "384" => "SHA384", "512" => "SHA512" }.freeze
      private_constant :SHARED_LOCK, :DIGESTS

      # Makes a fresh RSA key of the given size, for SETs the receiver must reject
      # (<tt>generate_key(1024, "weak")</tt>) or ones of another transmitter. #shared_key is faster.
      def generate_key(bits, key_id)
        SigningKey.new(key_id, OpenSSL::PKey::RSA.generate(bits))
      end

      # The 2048 bit key every default transmitter of the process signs with: generating one takes
      # a while, and the tests do not depend on the keys of two transmitters differing.
      def shared_key
        SHARED_LOCK.synchronize { @shared_key ||= generate_key(2048, "test-key") }
      end

      # The public JWK of a key of any type (a Hash with String keys): of a SigningKey with its
      # +kid+ and +use+, of an EasySsf::Signing::Signer (anything with a +public_jwk+) as it gives
      # it, of an OpenSSL::PKey without a +kid+; a Hash is taken for a public JWK as it is.
      def public_jwk(key)
        return key.public_jwk if key.respond_to?(:public_jwk)
        return key.transform_keys(&:to_s) if key.is_a?(Hash)

        # the jwt gem gives every key a kid, its thumbprint: a key that has none publishes none
        JWT::JWK.new(key).export.transform_keys(&:to_s).except("kid")
      end

      # The public key of a certificate (an OpenSSL::X509::Certificate) as a JWK that names the
      # certificate by <tt>x5t#S256</tt>, the SHA-256 thumbprint of its DER encoding (RFC 7517,
      # section 4.9).
      def certificate_jwk(certificate)
        digest = OpenSSL::Digest::SHA256.digest(certificate.to_der)
        public_jwk(certificate.public_key).merge("x5t#S256" => Keys.b64(digest))
      end

      # Signs the claims with +RS256+; +typ+ is the +typ+ header, left out if +nil+ or blank.
      # EasySsf::Signing::SECEVENT_JWT_TYPE makes a SET.
      def sign(key, typ, claims)
        sign_with(key, "RS256", typ, claims)
      end

      # Signs the claims as a JWS in compact serialization with any RSA or ECDSA algorithm of
      # RFC 7518 that fits the key: +RS256+, +PS256+, +ES256+, ... No minimum key size, unlike
      # EasySsf::Signing::Signer: tests need to sign with keys the receiver has to reject.
      #
      # +key+ is a SigningKey, whose +key_id+ becomes the +kid+, or a bare OpenSSL::PKey, for a
      # JWS without +kid+.
      #
      # Claims given as a String are signed as they are, for a payload no JSON writer produces.
      #
      # Raises ArgumentError for an algorithm that is not supported or does not fit the key.
      def sign_with(key, algorithm, typ, claims)
        header = { "alg" => algorithm }
        if key.is_a?(SigningKey)
          header["kid"] = key.key_id
          key = key.key
        end
        header["typ"] = typ unless Claims.blank?(typ)
        payload = claims.is_a?(String) ? claims : JSON.generate(claims)
        input = "#{Keys.b64(JSON.generate(header))}.#{Keys.b64(payload)}"
        "#{input}.#{Keys.b64(Keys.signature(key, algorithm, input))}"
      end

      # The claims as an unsecured JWT (RFC 7519, section 6): +alg+ of +none+, no signature.
      def unsigned(claims, typ = Signing::SECEVENT_JWT_TYPE)
        header = { "alg" => "none" }
        header["typ"] = typ unless Claims.blank?(typ)
        "#{Keys.b64(JSON.generate(header))}.#{Keys.b64(JSON.generate(claims))}."
      end

      # The claims of a JWS in compact serialization, without any verification.
      #
      # Raises ArgumentError if it is not a JWS whose payload is a JSON object.
      def claims_of(compact)
        parts = compact.to_s.split(".", -1)
        raise ArgumentError, "not a JWS in compact serialization" unless parts.length == 3

        Claims.parse(Keys.unb64(parts[1]).force_encoding(Encoding::UTF_8))
      end

      class << self
        # :nodoc:
        def b64(data)
          [data].pack("m0").tr("+/", "-_").delete("=")
        end

        # :nodoc:
        def unb64(segment)
          segment.tr("-_", "+/").unpack1("m")
        end

        # :nodoc:
        def signature(key, algorithm, input)
          family, size = algorithm.to_s.match(/\A(RS|PS|ES)(256|384|512)\z/)&.captures
          digest = DIGESTS[size]
          case [family, key]
          in ["RS", OpenSSL::PKey::RSA] then key.sign(digest, input)
          in ["PS", OpenSSL::PKey::RSA] then key.sign_pss(digest, input, salt_length: :digest, mgf1_hash: digest)
          in ["ES", OpenSSL::PKey::EC] then raw_ecdsa(key, key.sign(digest, input))
          else raise ArgumentError, "cannot sign with #{algorithm.inspect} and a #{key.class.name}"
          end
        end

        private

        # an ECDSA signature is DER encoded by OpenSSL and R || S in a JWS (RFC 7518, section 3.4)
        def raw_ecdsa(key, der)
          length = (key.group.degree + 7) / 8
          OpenSSL::ASN1.decode(der).value.map { |number| number.value.to_s(2).rjust(length, "\x00".b) }.join
        end
      end
    end
  end
end
