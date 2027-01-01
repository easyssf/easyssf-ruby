# frozen_string_literal: true

require "easy_ssf/receiver"
require "easy_ssf/rack"
require "easy_ssf/testing"
require "rack"

require_relative "scim_provisioning/config"
require_relative "scim_provisioning/user"
require_relative "scim_provisioning/user_directory"
require_relative "scim_provisioning/scim_provisioning_handler"
require_relative "scim_provisioning/demo_scim_provider"
require_relative "scim_provisioning/api"
require_relative "scim_provisioning/application"

# Mirrors the users of a SCIM service provider into a local directory from the SCIM Events (RFC
# 9967) the provider transmits over SSF: the Ruby port of the Spring Boot
# +example-scim-provisioning+ and of +examples/scim-provisioning+ of the Go port.
#
# The receiver polls the transmitter and hands the events to ScimProvisioningHandler, which
# applies them to the UserDirectory published at <tt>/users</tt>.
#
# No identity provider in reach emits SCIM Events, so the example brings its own transmitter: the
# in-process EasySsf::Testing::TestTransmitter of +easyssf-test+, which DemoScimProvider feeds
# with the life of two users and with the requests to <tt>/demo/scim</tt>. Against a real SCIM
# service provider, the receiver configuration (Config.receiver_config) is all that changes; the
# handler and the directory stay as they are.
module ScimProvisioning
  # Assembles the application against +transmitter+ (an EasySsf::Testing::TestTransmitter);
  # nothing is started. +config+ is the EasySsf::ReceiverConfig, Config.receiver_config for the
  # transmitter if +nil+; +demo+ adds the demo SCIM service provider; +logger+ is where
  # everything logs (EasySsf.logger if +nil+).
  def self.build(transmitter, config = nil, demo: true, logger: nil)
    directory = UserDirectory.new
    receiver = EasySsf::Receiver.new(
      config || Config.receiver_config(transmitter),
      # mirrors the SCIM Events into the directory
      handlers: [EasySsf.scim_handler(ScimProvisioningHandler.new(directory, logger: logger))],
      # the transmitter answers in-process
      http_client: transmitter.client,
      logger: logger
    )
    provider = demo ? DemoScimProvider.new(transmitter, logger: logger) : nil
    api = Sinatra.new(Api) do
      set :directory, directory
      set :demo, provider
    end
    rack = ::Rack::Builder.app do
      map(EasySsf::Rack::DEFAULT_HEALTH_PATH) { run EasySsf::Rack.health_app(receiver) }
      run api
    end
    Application.new(rack: rack, receiver: receiver, directory: directory, demo: provider)
  end
end
