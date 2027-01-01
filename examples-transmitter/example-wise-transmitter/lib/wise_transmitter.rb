# frozen_string_literal: true

require "easy_ssf/transmitting"
require "logger"
require "openssl"
require "rack"

require_relative "wise_transmitter/wise"
require_relative "wise_transmitter/wise/event_type"
require_relative "wise_transmitter/api"
require_relative "wise_transmitter/application"

# A trust domain authority that tells its relying parties what happens to its workloads, with
# the events of the OpenID Workload Identity Shared Events profile (WISE), which is a draft. The
# transmitter is the experimental +easyssf-transmitter+; what is of the profile is in Wise and in
# the two endpoints of Api. The port of the Spring Boot +example-wise-transmitter+ of the Java
# library and of +examples-transmitter/fastapi/wise-transmitter+ of the Python port.
#
# The endpoints that publish are open to everybody: this is a demo, a trust domain authority
# would publish from where it disables workloads, revokes credentials and rotates its keys.
module WiseTransmitter
  # The address the example listens on unless told otherwise, the port of the Java and Python
  # examples.
  DEFAULT_LISTEN = "localhost:9005"
  # The issuer by default: http on a loopback address, for a transmitter on the machine of a
  # developer.
  DEFAULT_ISSUER = "http://localhost:9005"
  # The bearer token of the one receiver, by default.
  DEFAULT_RECEIVER_TOKEN = "demo-token"
  # The trust domain the application is the authority of, by default; its workloads are under
  # it.
  DEFAULT_TRUST_DOMAIN = "trust.example.com"
  # What the paths of the application itself begin with; every other path is the transmitter's.
  OWN_PATHS = ["/workloads/", "/events/"].freeze

  class << self
    # The transmitter of the authority. What is of the profile:
    #
    # - it supports the event types of the family +wise+, which Wise.register names;
    # - a stream gets nothing until its receiver has added a subject: "Transmitters MUST verify
    #   that Receivers are authorized to receive events for the specified subjects" (WISE,
    #   "Authorization");
    # - a trust domain a receiver added (<tt>wimse://trust.example.com</tt>, the Workload
    #   Identifier Origin) stands for every workload under it
    #   (<tt>wimse://trust.example.com/workload/...</tt>).
    def transmitter(issuer, insecure_push_urls: [], http_client: nil, logger: nil)
      Wise.register
      settings = EasySsf::Transmitting::Settings.new(
        issuer,
        # the name of the family stands for all its event types
        events_supported: [Wise::FAMILY],
        default_subjects: EasySsf::Transmitting::Settings::DEFAULT_SUBJECTS_NONE,
        insecure_push_endpoint_urls: insecure_push_urls
      )
      signer = EasySsf::Signing::Signer.new(OpenSSL::PKey::RSA.new(2048), key_id: "example-wise-1")
      EasySsf::Transmitting::Transmitter.new(
        settings, signer, http_client: http_client, logger: logger,
                          subject_matcher: EasySsf::Transmitting.method(:uri_origin_matcher)
      )
    end

    # Assembles the application: the endpoints of the transmitter below its issuer, for the
    # receiver with +receiver_token+, and the two that publish,
    # <tt>POST /workloads/{workload}/disable</tt> and <tt>POST /events/{event}</tt>. Nothing is
    # started: the drainer of the outbox starts with <tt>transmitter.start</tt>.
    def build(issuer: DEFAULT_ISSUER, receiver_token: DEFAULT_RECEIVER_TOKEN, trust_domain: DEFAULT_TRUST_DOMAIN,
              insecure_push_urls: [], http_client: nil, logger: nil)
      logger ||= Logger.new($stderr, level: Logger::INFO)
      transmitter = transmitter(issuer, insecure_push_urls: insecure_push_urls, http_client: http_client,
                                        logger: logger)
      endpoints = EasySsf::Transmitting::Endpoints.new(
        transmitter, EasySsf::Transmitting::FixedTokenAuthenticator.new("demo", receiver_token), logger: logger
      )
      api = Sinatra.new(Api) do
        set :transmitter, transmitter
        set :trust_domain, trust_domain
      end
      # everything but the paths of the application is the transmitter's: metadata, keys, stream
      # management, poll
      ssf = EasySsf::Transmitting.rack_app(endpoints)
      rack = ->(env) { env["PATH_INFO"].to_s.start_with?(*OWN_PATHS) ? api.call(env) : ssf.call(env) }
      Application.new(rack: rack, transmitter: transmitter)
    end

    # The URLs of +SSF_INSECURE_PUSH_URLS+, separated by commas.
    def insecure_push_urls(value)
      value.to_s.split(",").map(&:strip).reject(&:empty?)
    end
  end
end
