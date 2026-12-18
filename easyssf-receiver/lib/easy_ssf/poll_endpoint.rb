# frozen_string_literal: true

module EasySsf
  # Supplies the poll endpoint: anything that responds to +call+, takes no argument and returns
  # the URL (a String), +nil+ (or a blank String) as long as it is not known: the stream is still
  # being registered. A lambda, a Method (<tt>stream.method(:poll_endpoint_url)</tt> of a
  # ReceiverStream) or an object; the +PollEndpoint+ callable of the Python port. It is called on
  # the thread of the poller and on the threads that call Poller#poll_now and Poller#stop.
  module PollEndpoint
    # The poll endpoint, +nil+ as long as it is not known.
    def call
      raise NotImplementedError, "#{self.class.name} does not implement call"
    end
  end

  # A PollEndpoint that is known in advance.
  def self.fixed_poll_endpoint(url)
    url = url.nil? ? nil : url.to_s.dup.freeze
    -> { url }
  end
end
