# frozen_string_literal: true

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
  end
end
