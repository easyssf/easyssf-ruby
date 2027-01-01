# frozen_string_literal: true

require "easy_ssf/transmitting"
require "logger"
require "openssl"
require "rack"

require_relative "example_transmitter/api"
require_relative "example_transmitter/application"

# An application on Sinatra that is an SSF transmitter: it publishes its metadata and keys, lets
# a receiver manage a stream, and delivers the events the application publishes, pushed or
# polled. The transmitter is the experimental +easyssf-transmitter+, a proof of concept that
# keeps everything in memory; the port of the Spring Boot +example-transmitter+ of the Java
# library and of +examples-transmitter/fastapi/transmitter+ of the Python port.
#
# The application contains no SSF code apart from ExampleTransmitter.transmitter and the one
# endpoint of its own, <tt>POST /logout</tt> (Api), which stands for whatever ends a session in
# a real application and publishes a session revoked event.
module ExampleTransmitter
  # The address the example listens on unless told otherwise, the port of the Java and Python
  # examples.
  DEFAULT_LISTEN = "localhost:9000"
  # The issuer by default: http on a loopback address, for a transmitter on the machine of a
  # developer.
  DEFAULT_ISSUER = "http://localhost:9000"
  # The bearer token of the one receiver, by default.
  DEFAULT_RECEIVER_TOKEN = "example-receiver-token"
  # The paths of the application itself; every other path is the transmitter's.
  OWN_PATHS = ["/logout"].freeze

  class << self
    # The transmitter of the application: its issuer, the events it supports and where it pushes
    # without TLS, which is nowhere unless +insecure_push_urls+ names URLs for development
    # (<tt>http://localhost:8081/*</tt>). A new stream gets a verification event. The signing
    # key is made when the application starts; a real application reads it from where it keeps
    # its secrets. +http_client+ is the Faraday::Connection SETs are pushed with.
    def transmitter(issuer, insecure_push_urls: [], http_client: nil, logger: nil)
      settings = EasySsf::Transmitting::Settings.new(
        issuer,
        events_supported: %w[CaepSessionRevoked CaepCredentialChange],
        insecure_push_endpoint_urls: insecure_push_urls,
        verify_stream_after_creation: true
      )
      signer = EasySsf::Signing::Signer.new(OpenSSL::PKey::RSA.new(2048), key_id: "example-1")
      EasySsf::Transmitting::Transmitter.new(settings, signer, http_client: http_client, logger: logger)
    end

    # Assembles the application: the endpoints of the transmitter below its issuer, for the
    # receiver with +receiver_token+, and <tt>POST /logout</tt>. Nothing is started: the drainer
    # of the outbox, which pushes what is published, starts with <tt>transmitter.start</tt>.
    def build(issuer: DEFAULT_ISSUER, receiver_token: DEFAULT_RECEIVER_TOKEN, insecure_push_urls: [],
              http_client: nil, logger: nil)
      logger ||= Logger.new($stderr, level: Logger::INFO)
      transmitter = transmitter(issuer, insecure_push_urls: insecure_push_urls, http_client: http_client,
                                        logger: logger)
      endpoints = EasySsf::Transmitting::Endpoints.new(
        transmitter, EasySsf::Transmitting::FixedTokenAuthenticator.new("example-receiver", receiver_token),
        logger: logger
      )
      api = Sinatra.new(Api) do
        set :transmitter, transmitter
        set :log, logger
      end
      # everything but the paths of the application is the transmitter's: metadata, keys, stream
      # management, poll
      ssf = EasySsf::Transmitting.rack_app(endpoints)
      rack = ->(env) { OWN_PATHS.include?(env["PATH_INFO"]) ? api.call(env) : ssf.call(env) }
      Application.new(rack: rack, transmitter: transmitter)
    end

    # The URLs of +SSF_INSECURE_PUSH_URLS+, separated by commas.
    def insecure_push_urls(value)
      value.to_s.split(",").map(&:strip).reject(&:empty?)
    end
  end
end
