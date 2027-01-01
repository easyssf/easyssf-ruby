# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Keeps the secrets of a transmitter, away from where it keeps its streams. The one secret
    # there is so far is the +authorization_header+ a receiver wants on the pushes to its stream
    # (RFC 8935, section 2): a credential the transmitter has to send again and again, so it
    # cannot keep a hash of it. The port of +SsfSecretStore+ of the Java proof of concept.
    #
    # A stream is stored with what #store returns in the place of the secret, a reference: the
    # path of the secret in a vault, for example. The secret itself is asked for with #resolve
    # right before a push, and for nothing else: a receiver that reads its stream is not shown
    # the header.
    #
    # It is called while a stream is created, changed or deleted and by the drainer that pushes.
    # What it raises from #store refuses the request of the receiver, from #resolve has the push
    # tried again later, and from #delete is logged. A duck type; PlainSecretStore is the
    # default, which keeps nothing.
    module SecretStore
      # Puts a secret away and returns what is kept with the stream in its place, which must not
      # be empty; the same reference as before if the secret of a stream is written to the same
      # place again. +context+ is a SecretContext.
      def store(context, secret)
        raise NotImplementedError, "#{self.class.name} does not implement store(context, secret)"
      end

      # The secret for what #store returned; +nil+ or empty if it is gone, and the SET is not
      # pushed without it then.
      def resolve(context, reference)
        raise NotImplementedError, "#{self.class.name} does not implement resolve(context, reference)"
      end

      # The secret is not needed any more: its stream was deleted, or got another one under
      # another reference.
      def delete(context, reference)
        raise NotImplementedError, "#{self.class.name} does not implement delete(context, reference)"
      end
    end
  end
end
