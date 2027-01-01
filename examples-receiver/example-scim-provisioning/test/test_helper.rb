# frozen_string_literal: true

require "bundler/setup"
require "minitest/autorun"
require "json"
require "logger"
require "rack/test"
require "easy_ssf/testing"
require "scim_provisioning"

# What the tests of the example share.
module ScimProvisioningTesting
  NO_LOG = Logger.new(File::NULL)

  # The application against the in-process transmitter, with a receiver that polls every 50
  # milliseconds; not started. It asks for one SET per poll: the receiver handles the SETs of
  # one poll response in the order of their jti, not in the order they were queued, and the
  # tests queue several SETs about one user faster than the receiver polls.
  def build(transmitter, demo:)
    config = ScimProvisioning::Config.receiver_config(transmitter)
    config.poll.interval = 0.05
    config.poll.initial_delay = 0
    config.poll.max_events = 1
    @applications ||= []
    @applications << ScimProvisioning.build(transmitter, config, demo: demo, logger: NO_LOG)
    @applications.last
  end

  # The application, started, once its receiver has registered its stream at the transmitter.
  def start(transmitter, demo:)
    application = build(transmitter, demo: demo)
    application.receiver.start
    EasySsf::Testing.eventually(what: "the receiver registers its stream") { !transmitter.streams.empty? }
    application
  end

  # Stops the demo and closes the receiver of every application built.
  def teardown
    (@applications || []).each do |application|
      application.demo&.stop
      application.receiver.close
    end
    super
  end
end
