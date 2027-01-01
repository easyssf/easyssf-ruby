# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # Whoever calls may not do an operation on a transmitter, as its authorizer says.
    class AccessDeniedError < StandardError
      # The TransmitterOperation that was refused.
      attr_reader :operation

      # +operation+ is the operation that was refused, +message+ what to say instead of that it
      # is not allowed.
      def initialize(operation, message = nil)
        super(message || "#{operation} is not allowed")
        @operation = operation
      end
    end

    # An authorizer that allows everything, the default.
    #
    # A *transmitter authorizer* (+authorizer:+ of a Transmitter) says whether whoever calls may
    # do an operation on a transmitter: anything that responds to +call+ with the
    # TransmitterOperation and the AuthorizationContext, returns if the caller may, and raises
    # AccessDeniedError if not, or what the framework of the application raises instead, so that
    # a request is answered as for every other check of the application. The caller is not
    # handed over, as the application knows who calls. It is asked by
    # Transmitter#stream_administration and #outbox_administration, which are what an
    # administration console is built on: not for what a receiver does with its own stream, nor
    # for what a transmitter does by itself, nor for the methods of Transmitter an application
    # calls from its own code. The port of +SsfTransmitterAuthorizer+ of the Java proof of
    # concept.
    ALLOW_ALL = ->(_operation, _context) {}

    class << self
      # Runs the block as the application itself and not for a caller: a job that tidies up, a
      # listener of the application. No authorizer is asked there. It holds for the thread (the
      # fiber) it is entered in, and not for a thread that is started inside the block.
      def as_system
        Thread.current[:easyssf_transmitter_system_caller] = system_depth + 1
        yield
      ensure
        Thread.current[:easyssf_transmitter_system_caller] = system_depth - 1
      end

      # Asks an authorizer unless the caller is the application itself (as_system): what the
      # administration of a transmitter calls before it does or returns anything.
      #
      # Raises AccessDeniedError if the caller may not, or whatever else the authorizer raises.
      def authorize(authorizer, operation, context)
        authorizer.call(operation, context) unless system_depth.positive?
        nil
      end

      private

      def system_depth
        Thread.current[:easyssf_transmitter_system_caller].to_i
      end
    end
  end
end
