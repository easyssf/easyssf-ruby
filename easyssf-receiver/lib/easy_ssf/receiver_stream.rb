# frozen_string_literal: true

module EasySsf
  # Holds the configuration of the stream this receiver gets its events from, once it is known:
  # after the StreamRegistrar has registered or looked up the stream at the transmitter. Safe for
  # concurrent use: the registrar sets the configuration on its thread, the others read it.
  class ReceiverStream
    # +configuration+ is the StreamConfiguration if it is known already.
    def initialize(configuration = nil)
      @mutex = Mutex.new
      @configuration = configuration
    end

    # The configuration of the stream (a StreamConfiguration), +nil+ as long as it is not known.
    def configuration
      @mutex.synchronize { @configuration }
    end

    # Sets the configuration once the stream is known; the +set_configuration+ of the Python port.
    def configuration=(configuration)
      @mutex.synchronize { @configuration = configuration }
    end

    # The identifier of the stream, +nil+ as long as it is not known.
    def stream_id
      configuration&.stream_id
    end

    # The audiences of the SETs of the stream, empty as long as they are not known.
    def audience
      configuration&.audience || []
    end

    # The poll endpoint of a stream with poll delivery, +nil+ as long as the stream is not known
    # or it is delivered otherwise.
    def poll_endpoint_url
      configuration = self.configuration
      return nil if configuration.nil? || configuration.delivery_method_uri != POLL_URI

      configuration.delivery_endpoint_url
    end

    def inspect
      "#<#{self.class.name} #{configuration.inspect}>"
    end
  end
end
