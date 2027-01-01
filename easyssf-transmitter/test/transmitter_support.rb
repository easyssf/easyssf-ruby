# frozen_string_literal: true

require "json"
require "logger"
require "easy_ssf/transmitting"
require "easy_ssf/testing"

# What the tests of the transmitter share: a transmitter with its endpoints, called as the
# receivers of the tokens below, and a pusher that answers as a test says.
# +tests/transmitter_support.py+ of the Python port, without its database backends.
module TransmitterSupport
  include EasySsf
  include EasySsf::Transmitting

  ISSUER = "https://idp.example/t1"
  TOKEN = "manage-token"
  READ_TOKEN = "read-token"
  OTHER_TOKEN = "other-token"
  PUSH_URL = "https://app.example/ssf/push"
  EVENTS = %w[CaepSessionRevoked CaepCredentialChange].freeze
  ALICE = EasySsf::Subjects.iss_sub("https://idp.example", "alice").freeze

  # Answers pushes as a test says, and remembers them.
  class ScriptedPusher
    include EasySsf::Transmitting::SetPusher

    attr_reader :pushed, :answers, :headers

    def initialize
      @pushed = []
      @headers = []
      @answers = []
    end

    def answer(outcome, retry_after: nil, error: nil)
      @answers << EasySsf::Transmitting::PushResult.new(outcome: outcome, error: error || outcome.to_s,
                                                        retry_after: retry_after)
    end

    def push(endpoint_url, authorization_header, encoded_set, headers: nil)
      @pushed << [endpoint_url, authorization_header, encoded_set]
      @headers << (headers || {}).to_h
      @answers.shift || EasySsf::Transmitting::PushResult.new(outcome: EasySsf::Transmitting::PushOutcome::DELIVERED)
    end
  end

  # A transmitter with its endpoints, called as the receivers of the tokens above.
  class Fixture
    attr_reader :transmitter, :endpoints, :pusher, :clock

    def initialize(transmitter, endpoints, pusher, clock)
      @transmitter = transmitter
      @endpoints = endpoints
      @pusher = pusher
      @clock = clock
    end

    def call(method, path, body = nil, token: TOKEN, url: nil, headers: {})
      headers = headers.merge("authorization" => "Bearer #{token}") unless token.nil?
      content = body.nil? || body.is_a?(String) ? body.to_s : JSON.generate(body)
      @endpoints.handle(
        EasySsf::Transmitting::EndpointRequest.new(http_method: method, url: url || "#{ISSUER}#{path}",
                                                   headers: headers, body: content)
      )
    end

    # The body of the answer, parsed; raises unless the status is the expected one.
    def json(method, path, body = nil, token: TOKEN, status: 200)
      response = call(method, path, body, token: token)
      raise "#{method} #{path} was answered with #{response.status} #{response.body}" unless response.status == status

      response.body.empty? ? nil : JSON.parse(response.body)
    end

    def create(body = nil, token: TOKEN)
      json("POST", "/streams", body || {}, token: token, status: 201)
    end

    def push_stream(events = nil, header: "Bearer push-secret")
      delivery = { "method" => EasySsf::PUSH_URI, "endpoint_url" => PUSH_URL, "authorization_header" => header }
      create({ "delivery" => delivery, "events_requested" => events || EVENTS })["stream_id"]
    end

    def poll_stream(events = nil, token: TOKEN)
      create({ "delivery" => { "method" => EasySsf::POLL_URI }, "events_requested" => events || EVENTS },
             token: token)["stream_id"]
    end

    def poll(stream_id, body = nil, token: TOKEN)
      json("POST", "/poll/#{stream_id}", body || {}, token: token)
    end

    # The statuses of the entries of a stream, in the order they were queued.
    def statuses(stream_id)
      @transmitter.outbox.of_stream(ISSUER, stream_id).map(&:status)
    end
  end

  def quiet
    Logger.new(File::NULL)
  end

  def signer
    key = EasySsf::Testing.shared_key
    EasySsf::Signing::Signer.new(key.key, key_id: key.key_id)
  end

  def authenticator
    ReceiverAuthenticator.any_of(
      FixedTokenAuthenticator.new("receiver", TOKEN),
      FixedTokenAuthenticator.new("reader", READ_TOKEN, access: ReceiverAccess::READ),
      FixedTokenAuthenticator.new("other", OTHER_TOKEN)
    )
  end

  # A fixture; +settings+ are keywords of Settings, and +issuer+ the issuer, +transmitter+
  # keywords of the Transmitter (mappers, a filter, metrics, a signer), +registrations+ the
  # registrations of its receivers, +cors_enabled+ the one of the Endpoints.
  def new_fixture(issuer: ISSUER, transmitter: {}, registrations: [], cors_enabled: true, **settings)
    clock = EasySsf::Testing::ManualClock.new
    pusher = ScriptedPusher.new
    parts = { registrations: InMemoryReceiverRegistrationStore.new, logger: quiet }.merge(transmitter)
    registrations.each { |registration| parts[:registrations].save(issuer, registration) }
    built = Transmitter.new(
      Settings.new(issuer, events_supported: EVENTS, **settings), parts.delete(:signer) || signer,
      pusher: pusher, outbox_settings: OutboxSettings.new(interval: 3600), clock: clock, **parts
    )
    Fixture.new(built, Endpoints.new(built, authenticator, cors_enabled: cors_enabled, logger: quiet), pusher, clock)
  end

  def token_of(encoded_set)
    EventToken.parse(EasySsf::Testing.claims_of(encoded_set))
  end

  def types_of(sets)
    sets.values.map { |encoded| token_of(encoded).events.keys.first }
  end

  def jti_of(encoded_set)
    EasySsf::Testing.claims_of(encoded_set)["jti"]
  end
end
