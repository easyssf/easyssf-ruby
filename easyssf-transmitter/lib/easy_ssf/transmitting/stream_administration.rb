# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What the application itself does with the streams of a transmitter, as opposed to what a
    # receiver does with its own through the stream management API: look at all of them, pause,
    # disable and enable one, delete one, have one verified. It is not behind the endpoints and
    # asks for no receiver; the authorizer is asked before each operation, with the receiver of
    # the stream where the operation is about one stream. Transmitter#stream_administration is
    # the one of a transmitter. The port of +SsfStreamAdministrationService+ of the Java proof
    # of concept.
    #
    # A stream holds what stands for the +Authorization+ header of its pushes
    # (<tt>stream.request.delivery.authorization_header</tt>), the header itself unless the
    # transmitter has a SecretStore: whatever shows streams to people should leave it out.
    class StreamAdministration
      # +transmitter+ is the Transmitter whose streams are looked at; +authorizer+ says whether
      # the caller may do an operation, everything is allowed by default.
      def initialize(transmitter, authorizer: nil)
        @transmitter = transmitter
        @authorizer = authorizer || ALLOW_ALL
        freeze
      end

      # All streams of the transmitter, of every receiver.
      def streams
        check(TransmitterOperation::STREAM_READ)
        @transmitter.stream_store.all(@transmitter.issuer)
      end

      # The stream, +nil+ if the transmitter has none with that identifier.
      def find(stream_id)
        check(TransmitterOperation::STREAM_READ, stream_id)
      end

      # Changes the status of a stream and tells its receiver with a stream updated event (SSF
      # 1.0, section 8.1.5). A stream that has the status already is left as it is and no event
      # is sent. The status is the receiver's to change as well (section 8.1.2.2): a stream that
      # is paused or disabled here can be enabled by its receiver.
      #
      # Raises KeyError if there is no such stream.
      def update_status(stream_id, state, reason: nil)
        check(TransmitterOperation::STREAM_STATUS, stream_id)
        @transmitter.set_status(stream_id, state, reason: reason)
      end

      # Deletes a stream, with what waits for it and what its receiver registered. The receiver
      # is not told: there is no event for it, its next request for the stream is answered with
      # 404.
      #
      # Raises KeyError if there is no such stream.
      def delete_stream(stream_id)
        check(TransmitterOperation::STREAM_DELETE, stream_id)
        @transmitter.remove_stream(stream_id)
      end

      # Pauses, disables or deletes the streams whose receiver was not seen for the inactivity
      # timeout, as the settings of the transmitter say, ahead of the transmitter doing so by
      # itself. Returns the identifiers of the streams it acted on.
      def expire_inactive_streams
        check(TransmitterOperation::STREAM_EXPIRE)
        @transmitter.expire_inactive_streams
      end

      # Sends a verification event to a stream that its receiver did not ask for, to see that the
      # stream delivers (SSF 1.0, section 8.1.4.1). It has no +state+. A disabled stream gets one
      # only if the registration of its receiver says so (+verification_regardless_of_status+).
      #
      # Raises KeyError if there is no such stream.
      def send_verification(stream_id)
        check(TransmitterOperation::STREAM_VERIFY, stream_id)
        @transmitter.verify_stream(stream_id)
      end

      private

      def check(operation, stream_id = nil)
        issuer = @transmitter.issuer
        stream = stream_id.nil? ? nil : @transmitter.stream_store.find(issuer, stream_id)
        # before the answer: whoever may not look does not learn whether it is there
        context = AuthorizationContext.new(issuer: issuer, receiver: stream&.receiver, stream_id: stream_id)
        Transmitting.authorize(@authorizer, operation, context)
        stream
      end
    end
  end
end
