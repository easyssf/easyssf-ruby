# frozen_string_literal: true

require "json"
require "openssl"

module EasySsf
  module Testing
    # A key a transmitter signs with: the +key_id+ (the +kid+ the signed tokens carry) and the
    # private +key+, an <tt>OpenSSL::PKey::RSA</tt> (or an <tt>OpenSSL::PKey::EC</tt>).
    SigningKey = Data.define(:key_id, :key) do
      # The same key under another +kid+.
      def with_key_id(key_id)
        with(key_id: key_id)
      end

      # The public key as a JWK (a Hash with String keys) with the +kid+ and +use+.
      def public_jwk
        JWT::JWK.new(key).export.transform_keys(&:to_s).merge("kid" => key_id, "use" => "sig")
      end

      # The key as an EasySsf::Signing::Signer, for SETs built with EasySsf.new_set. +algorithm+
      # is +RS256+ for an RSA key and the ES algorithm of the curve for an EC key if +nil+.
      #
      # Raises ArgumentError for a key below 2048 bits or an algorithm that does not fit the key,
      # as the signer does.
      def signer(algorithm = nil)
        Signing::Signer.new(key, key_id: key_id, algorithm: algorithm)
      end

      def inspect
        "#<#{self.class.name} key_id=#{key_id.inspect} #{key.class.name}>"
      end
    end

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
      # Raises ArgumentError for an algorithm that is not supported or does not fit the key.
      def sign_with(key, algorithm, typ, claims)
        header = { "alg" => algorithm }
        if key.is_a?(SigningKey)
          header["kid"] = key.key_id
          key = key.key
        end
        header["typ"] = typ unless Claims.blank?(typ)
        input = "#{Keys.b64(JSON.generate(header))}.#{Keys.b64(JSON.generate(claims))}"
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

  Testing.extend(Testing::Keys)
end
