# frozen_string_literal: true

module ScimProvisioning
  # The configuration of the example: where it listens and whether the demo plays on startup,
  # the flags of <tt>bin/scim-provisioning</tt>, and the configuration of the receiver.
  class Config
    # The address the example listens on unless told otherwise, the port of the Java and Go
    # examples.
    DEFAULT_LISTEN = "localhost:8083"
    # The path under which the API of the demo SCIM service provider lives.
    DEMO_PATH = "/demo/scim"

    # The SCIM Events the receiver asks the transmitter for when it registers its stream, by alias:
    # everything ScimProvisioningHandler has a method for.
    EVENTS_REQUESTED = %w[
      ScimFeedAdd ScimFeedRemove ScimProvCreateFull ScimProvCreateNotice ScimProvPatchFull ScimProvPatchNotice
      ScimProvPutFull ScimProvPutNotice ScimProvDelete ScimProvActivate ScimProvDeactivate
    ].freeze

    # The configuration of the receiver (an EasySsf::ReceiverConfig), the +application.yaml+ of the
    # Spring Boot example: it authenticates with the access token of the transmitter, registers
    # its own POLL stream on startup, asks for the SCIM Events it mirrors and polls every two
    # seconds. The transmitter assigns the audience of the SETs when the stream is created.
    #
    # +transmitter+ is the EasySsf::Testing::TestTransmitter the example brings along. For a real
    # SCIM service provider, set its issuer, the token (or +oauth2+ with client credentials) and
    # the delivery method here.
    def self.receiver_config(transmitter)
      EasySsf::ReceiverConfig.from_hash(
        {
          "transmitter-issuer" => transmitter.issuer,
          "transmitter-access-token" => EasySsf::Testing::ACCESS_TOKEN,
          "delivery-method" => "poll",
          "poll" => { "interval" => "2s", "initial-delay" => "1s" },
          "stream" => {
            "management" => "receiver",
            "events-requested" => EVENTS_REQUESTED,
            "description" => "example-scim-provisioning"
          }
        }
      )
    end

    # The host to bind to.
    attr_reader :host
    # The port to bind to.
    attr_reader :port
    # Whether the demo provider plays the life of two users on startup.
    attr_reader :autoplay

    # +listen+ is <tt>host:port</tt> or <tt>:port</tt> for all interfaces, +autoplay+ whether the
    # demo provider plays the life of two users on startup.
    #
    # Raises ArgumentError if +listen+ has no port.
    def initialize(listen: DEFAULT_LISTEN, autoplay: true)
      host, _, port = listen.to_s.rpartition(":")
      @host = host.empty? ? "0.0.0.0" : host
      @port = Integer(port, 10, exception: false)
      raise ArgumentError, "listen must be host:port or :port, not #{listen.inspect}" unless @port&.positive?

      @autoplay = autoplay
    end
  end
end
