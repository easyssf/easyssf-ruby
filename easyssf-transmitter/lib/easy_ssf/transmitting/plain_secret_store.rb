# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A SecretStore that keeps nothing: a secret is its own reference and stays with the stream,
    # in clear text.
    class PlainSecretStore
      include SecretStore

      # The secret itself.
      def store(_context, secret)
        secret
      end

      # The reference, which is the secret.
      def resolve(_context, reference)
        reference
      end

      # Nothing: the secret went with the stream.
      def delete(_context, _reference)
        nil
      end
    end
  end
end
