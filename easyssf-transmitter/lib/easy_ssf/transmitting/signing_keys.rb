# frozen_string_literal: true

require "json"
require "jwt"

module EasySsf
  module Transmitting
    # The keys of a transmitter: the one that signs, and the ones that are published besides, so
    # that a signing key can change while SETs signed with the one before are still on their
    # way. The port of the rotation of +NimbusSsfSetSigner+ of the Java proof of concept.
    #
    # A key changes in three steps: publish the next key ahead (+published+, or #rotate on every
    # node at about the same time), sign with it (#rotate), and take the old one out when every
    # SET signed with it was delivered or given up (#retire). A receiver caches the JWK Set and
    # fetches it again for a key id it does not know, which is why a key id names one key for
    # good. Safe for concurrent use: the keys are replaced as a whole.
    class SigningKeys
      # The members of a JWK that are private: of an RSA key (RFC 7518, section 6.3.2), of an EC
      # key (section 6.2.2), and the key of an +oct+ key.
      PRIVATE_MEMBERS = %w[d p q dp dq qi oth k].freeze
      KEY_SHAPE = %w[kty crv n e x y].freeze
      PUBLIC_OPERATION = { "sign" => "verify", "verify" => "verify" }.freeze
      private_constant :PRIVATE_MEMBERS, :KEY_SHAPE, :PUBLIC_OPERATION

      # The keys of a JWK Set as a file or a secret holds it (JSON text or a Hash): the first
      # private key signs, with the algorithm that fits it (its +alg+ if it has one), and all
      # are published, the others by their public part. So one file serves every node: the key
      # before as its public part, the current one, and the next.
      #
      # Raises ArgumentError if the text is no JWK Set, it has no private key that can sign, or
      # what SigningKeys.new refuses. The message has nothing of a private key.
      def self.of_jwk_set(jwk_set)
        begin
          document = jwk_set.is_a?(String) ? JSON.parse(jwk_set) : jwk_set
        rescue JSON::ParserError
          # the parser quotes what it stumbled over, which may be a part of a private key
          # without the cause: what the parser says quotes the text, which has the private key
          raise ArgumentError, "the JWK Set is no JSON", cause: nil
        end
        entries = document.is_a?(Hash) ? (document["keys"] || document[:keys]) : nil
        unless entries.is_a?(Array) && entries.all?(Hash)
          raise ArgumentError, "the JWK Set has no keys array of JSON objects"
        end

        entries = entries.map { |entry| entry.transform_keys(&:to_s) }
        signing = entries.find { |entry| entry.key?("d") }
        raise ArgumentError, "the JWK Set has no private key to sign with" if signing.nil?

        new(signer_of(signing), entries.reject { |entry| entry.equal?(signing) })
      end

      def self.signer_of(jwk)
        key_id = jwk["kid"]
        name = key_id.is_a?(String) && !Claims.blank?(key_id) ? key_id : "without a key id"
        begin
          key = JWT::JWK.new(jwk).signing_key
        rescue StandardError
          raise ArgumentError, "the private key #{name} of the JWK Set is no key that can be read", cause: nil
        end
        Signing::Signer.new(key, key_id: key_id, algorithm: jwk["alg"].is_a?(String) ? jwk["alg"] : nil)
      end
      private_class_method :signer_of

      # +signer+ is the key that signs, a Signing::Signer. +published+ are the keys that are
      # published besides: a key that signed before, or one that signs next, each a
      # Signing::Signer or a JWK (a Hash, of which the public part is published).
      #
      # Raises ArgumentError if a published key has no key id or no public part, or two keys
      # have the same key id: a receiver finds the key of a SET by it, so it has to name one key.
      def initialize(signer, published = [])
        raise ArgumentError, "the key that signs must be a Signer" unless signer.is_a?(Signing::Signer)

        others = {}
        published.each do |key|
          public = published_part(key)
          key_id = public["kid"]
          raise ArgumentError, "Two keys have the key id #{key_id}" if key_id == signer.key_id || others.key?(key_id)

          others[key_id] = public
        end
        @lock = Mutex.new
        @keys = [signer, others.values.freeze].freeze
      end

      # The key that signs.
      def signer
        keys[0]
      end

      # The key id of the key that signs.
      def key_id
        signer.key_id
      end

      # The key ids of the keys in the JWK Set, the one that signs first.
      def published_key_ids
        signer, others = keys
        [signer.key_id, *others.map { |other| other["kid"] }]
      end

      # Signs the claims as a SET with the key that signs now.
      def sign(claims)
        signer.sign(claims)
      end

      # The public key of the key that signs, as a JWK.
      def public_jwk
        signer.public_jwk
      end

      # The JWK Set to publish: the public part of the key that signs, and the others. Never a
      # private key.
      def jwk_set
        signer, others = keys
        { "keys" => [signer.public_jwk, *others.map(&:dup)] }
      end

      # Starts signing with another key. The key that signed until now stays published, see
      # #retire. The new key has a key id that no published key has, unless it is that key,
      # published ahead.
      #
      # Raises ArgumentError if the key has the key id of the key that signs or of another key.
      def rotate(signer)
        raise ArgumentError, "the key that signs must be a Signer" unless signer.is_a?(Signing::Signer)

        @lock.synchronize do
          current, others = @keys
          next if signer.equal?(current)

          ahead = others.find { |other| other["kid"] == signer.key_id }
          if signer.key_id == current.key_id || (!ahead.nil? && !same_key?(ahead, signer.public_jwk))
            raise ArgumentError, "Two keys have the key id #{signer.key_id}"
          end

          # without the key itself, should it have been published ahead
          remaining = others.reject { |other| other["kid"] == signer.key_id }
          @keys = [signer, [current.public_jwk, *remaining].freeze].freeze
        end
        nil
      end

      # Takes a key that does not sign out of the JWK Set: every SET signed with it was
      # delivered or given up, and verified. A SET that is still on its way cannot be verified
      # after that. Whether the key was published; +false+ also for the key that signs, which is
      # not taken out.
      def retire(key_id)
        @lock.synchronize do
          signer, others = @keys
          remaining = others.reject { |other| other["kid"] == key_id }
          next false if remaining.length == others.length

          @keys = [signer, remaining.freeze].freeze
          true
        end
      end

      # The key ids, never a key.
      def inspect
        "#<#{self.class.name} key_ids=#{published_key_ids.inspect}>"
      end

      private

      def keys
        @lock.synchronize { @keys }
      end

      def same_key?(first, second)
        KEY_SHAPE.all? { |member| first[member] == second[member] }
      end

      # The public part of a key as it is published: of a signer, or of a JWK, whose private
      # members are left out.
      def published_part(key)
        return key.public_jwk if key.is_a?(Signing::Signer)
        raise ArgumentError, "a published key must be a Signer or a JWK" unless key.is_a?(Hash)

        jwk = key.transform_keys(&:to_s)
        key_id = jwk["kid"]
        raise ArgumentError, "a published key must have a key id" unless key_id.is_a?(String) && !Claims.blank?(key_id)

        public = jwk.except(*PRIVATE_MEMBERS)
        begin
          # what the parser says may quote the key: not passed on
          raise ArgumentError if jwk["kty"] == "oct"

          JWT::JWK.new(public).verify_key
        rescue StandardError
          raise ArgumentError, "the published key #{key_id} is no JWK with a public part", cause: nil
        end
        operations = public["key_ops"]
        if jwk.key?("d") && operations.is_a?(Array)
          # what a private key is for, its public part is not (RFC 7517, section 4.3)
          public["key_ops"] = operations.filter_map { |operation| PUBLIC_OPERATION[operation] }.uniq
        end
        public.freeze
      end
    end
  end
end
