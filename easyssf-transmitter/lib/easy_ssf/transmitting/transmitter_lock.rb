# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # A lock that the nodes of an application share, for what only one of them may do at a time:
    # changing the streams of a transmitter, so that the rules that hold across the streams of a
    # receiver, how many it has and which event types each delivers, are checked against streams
    # nobody else is changing. The port of +SsfTransmitterLock+ of the Java proof of concept.
    #
    # Where several nodes work on one database the lock has to be the database's or the
    # cluster's. LocalTransmitterLock is for one process. The SETs of the outbox need no lock
    # here: a drainer claims each of them by itself. A duck type.
    module TransmitterLock
      # Takes the lock if nobody has it: whether the caller has it now. The same holder may take
      # a lock again that it has; after +lease+ seconds the lock is free again whatever became
      # of its holder.
      def try_acquire(name, holder, lease)
        raise NotImplementedError, "#{self.class.name} does not implement try_acquire(name, holder, lease)"
      end

      # Gives the lock back, if the holder still has it.
      def release(name, holder)
        raise NotImplementedError, "#{self.class.name} does not implement release(name, holder)"
      end
    end

    # The name of the lock the streams of the transmitter with that issuer are changed under,
    # the same as in the Java library.
    def self.streams_lock_name(issuer)
      "easyssf-streams:#{issuer}"
    end
  end
end
