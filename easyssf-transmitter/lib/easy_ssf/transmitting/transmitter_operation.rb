# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What whoever operates a transmitter does with it, as opposed to what a receiver does with
    # its own stream: an action on a kind of thing, <tt>stream:delete</tt>. The value is what a
    # permission or a role of a framework is made of.
    class TransmitterOperation < Enum
      # Looking at streams: all of a transmitter, or one.
      STREAM_READ = value("stream:read")
      # Pausing, disabling or enabling a stream (SSF 1.0, section 8.1.2).
      STREAM_STATUS = value("stream:status")
      # Deleting a stream.
      STREAM_DELETE = value("stream:delete")
      # Sending a verification event its receiver did not ask for (SSF 1.0, section 8.1.4.1).
      STREAM_VERIFY = value("stream:verify")
      # Pausing, disabling or deleting the streams whose receiver was not seen for the inactivity
      # timeout, ahead of the transmitter doing so by itself.
      STREAM_EXPIRE = value("stream:expire")
      # Looking at the outbox: counts, and entries.
      OUTBOX_READ = value("outbox:read")
      # Queueing entries anew that were given up or delivered.
      OUTBOX_RETRY = value("outbox:retry")
      # Removing entries of the outbox for good.
      OUTBOX_DELETE = value("outbox:delete")

      # The kind of thing the operation is about: +stream+ or +outbox+.
      def resource
        value.partition(":").first
      end

      # What is done with it: +read+, +delete+, ...
      def action
        value.partition(":").last
      end

      # Whether the operation changes nothing.
      def read?
        action == "read"
      end
    end
  end
end
