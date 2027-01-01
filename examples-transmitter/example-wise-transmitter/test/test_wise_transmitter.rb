# frozen_string_literal: true

require "test_helper"

# The WISE example with a relying party that manages its stream and polls, in-process: the port
# of +test_example_wise_transmitter.py+ of the Python example, the tests of
# +ExampleWiseTransmitterApplicationTests+ of the Java library. What must not happen first.
class WiseTransmitterTest < Minitest::Test
  include Rack::Test::Methods

  Wise = WiseTransmitter::Wise
  ISSUER = "https://authority.example"
  WISE = Wise::NAMESPACE
  AUTHORIZED = { "HTTP_AUTHORIZATION" => "Bearer #{WiseTransmitter::DEFAULT_RECEIVER_TOKEN}" }.freeze
  JSON_BODY = { "CONTENT_TYPE" => "application/json" }.freeze

  attr_reader :app

  def setup
    @application = WiseTransmitter.build(issuer: ISSUER, logger: Logger.new(File::NULL))
    @app = @application.rack
    header "Host", "authority.example"
    env "rack.url_scheme", "https"
  end

  # Posts a JSON body and returns the response.
  def send_json(path, body, headers = {})
    post path, JSON.generate(body), JSON_BODY.merge(headers)
    last_response
  end

  def answer
    JSON.parse(last_response.body)
  end

  def path_of(url)
    URI.parse(url).path
  end

  # A stream of the relying party, and the path of its poll endpoint.
  def new_stream(request)
    created = send_json("/streams", request, AUTHORIZED)

    assert_equal 201, created.status, created.body
    [answer, path_of(answer["delivery"]["endpoint_url"])]
  end

  def follow(stream_id, subject)
    body = { "stream_id" => stream_id, "subject" => { "format" => "uri", "uri" => subject } }
    added = send_json("/subjects/add", body, AUTHORIZED)

    assert_equal 200, added.status, added.body
  end

  # The claims of the SETs the relying party has not acknowledged.
  def polled(poll)
    response = send_json(poll, {}, AUTHORIZED)

    assert_equal 200, response.status, response.body
    answer["sets"].values.map { |encoded| EasySsf::Testing.claims_of(encoded) }
  end

  # The event type and the payload of the one event of a SET.
  def event_of(claims)
    claims["events"].first
  end

  def sets_of(path, body = {})
    send_json(path, body)
    answer["sets"]
  end

  # what must not happen

  def test_event_that_the_profile_does_not_have_or_that_lacks_what_it_needs_is_refused
    assert_equal 404, send_json("/events/workload-teleported?workload=ledger", {}).status
    # an event about a workload names the workload
    assert_equal 400, send_json("/events/workload-enabled", {}).status
    # and has the members the profile requires
    assert_equal 400, send_json("/events/credential-issued?workload=ledger", {}).status
    assert_equal 400, send_json("/events/trust-anchor-added", { "anchor_type" => "jwks" }).status
    assert_equal 200, send_json("/events/credential-issued?workload=ledger", { "credential_type" => "wit" }).status
  end

  def test_relying_party_learns_nothing_about_what_it_does_not_follow_or_did_not_ask_for
    get "/.well-known/ssf-configuration"

    # a stream gets the events of the subjects its receiver adds, and of no others
    assert_equal "NONE", answer["default_subjects"]
    assert_equal "/subjects/add", path_of(answer["add_subject_endpoint"])
    get "/streams"

    assert_equal 401, last_response.status
    stream, poll = new_stream({ "delivery" => { "method" => EasySsf::POLL_URI },
                                "events_requested" => ["#{WISE}workload-disabled"] })

    # nothing about a workload the relying party does not follow
    assert_empty sets_of("/workloads/payment-service/disable")
    # a workload of another trust domain is none of the one it follows, and a path is no origin
    follow(stream["stream_id"], "wimse://partner.example.org")
    follow(stream["stream_id"], "wimse://trust.example.com/workload")

    assert_empty sets_of("/workloads/payment-service/disable")
    follow(stream["stream_id"], "wimse://trust.example.com")

    # an event the stream did not ask for is not delivered
    assert_empty sets_of("/events/credential-compromised?workload=payment-service", { "credential_type" => "wit" })
    assert_empty polled(poll)
  end

  # what must happen

  def test_relying_party_follows_a_trust_domain_and_learns_what_happens_to_its_workloads
    requested = %w[workload-disabled credential-revoked trust-anchor-rotated].map { |name| WISE + name }
    stream, poll = new_stream({ "delivery" => { "method" => EasySsf::POLL_URI }, "events_requested" => requested })
    # it follows the trust domain, by its Workload Identifier Origin, and with it every workload
    # of the trust domain
    follow(stream["stream_id"], "wimse://trust.example.com")
    disabled = send_json("/workloads/payment-service/disable?reason=compromise", {})

    assert_equal 200, disabled.status
    txn = answer["txn"]
    sets = polled(poll)

    # the workload that was disabled and its credential that was revoked with it
    assert_equal ["#{WISE}credential-revoked", "#{WISE}workload-disabled"], sets.map { |claims|
      event_of(claims)[0]
    }.sort
    sets.each do |claims|
      # one cause: the same txn (WISE, "Correlating Related Events")
      assert_equal txn, claims["txn"]
      # the subject is the workload, a top-level sub_id in the uri format
      assert_equal({ "format" => "uri", "uri" => "wimse://trust.example.com/workload/payment-service" },
                   claims["sub_id"])
      # every WISE event says when it happened, as a number
      assert_kind_of Integer, event_of(claims)[1]["event_timestamp"]
    end
    revoked = sets.map { |claims| event_of(claims) }.find { |event_type, _| event_type.end_with?("revoked") }[1]

    assert_equal %w[wit compromise], revoked.values_at("credential_type", "reason")
    # an event about the trust domain itself has the trust domain as its subject
    refute_empty sets_of("/events/trust-anchor-rotated",
                         { "anchor_type" => "jwks", "trust_domain" => "trust.example.com" })
    everything = polled(poll)

    assert_equal 3, everything.length
    about_the_domain = everything.find { |claims| event_of(claims)[0] == "#{WISE}trust-anchor-rotated" }

    assert_equal({ "format" => "uri", "uri" => "wimse://trust.example.com" }, about_the_domain["sub_id"])
    assert_equal "trust.example.com", event_of(about_the_domain)[1]["trust_domain"]
  end

  def test_every_event_type_of_the_profile_is_delivered_to_a_stream_that_follows_its_subject
    # without events_requested a stream asks for every event type
    stream, poll = new_stream({ "delivery" => { "method" => EasySsf::POLL_URI } })
    follow(stream["stream_id"], "wimse://trust.example.com")
    # the partner of a federation is another trust domain
    follow(stream["stream_id"], "wimse://partner.example.org")

    assert_equal 26, Wise.event_types.length
    subjects = Wise.event_types.to_h do |event_type|
      assert_includes stream["events_delivered"], event_type.uri
      federation = event_type.name.start_with?("trust-domain-federation")
      domain = federation ? "partner.example.org" : "trust.example.com"
      payload = event_type.required.to_h { |member| [member, member == "trust_domain" ? domain : "x"] }
      path = "/events/#{event_type.name}#{"?workload=ledger" if event_type.about_a_workload?}"
      published = send_json(path, payload)

      assert_equal 200, published.status, "#{event_type.alias_name} #{published.body}"
      assert_equal event_type.alias_name, answer["event"]
      refute_empty answer["sets"]
      about = event_type.about_a_workload? ? "wimse://trust.example.com/workload/ledger" : "wimse://#{domain}"
      [event_type.uri, about]
    end

    assert_equal(subjects, polled(poll).to_h { |claims| [event_of(claims)[0], claims["sub_id"]["uri"]] })
  end

  def test_publication_always_adds_a_numeric_event_timestamp
    stream, poll = new_stream({ "delivery" => { "method" => EasySsf::POLL_URI } })
    follow(stream["stream_id"], "wimse://trust.example.com")

    [nil, "yesterday"].each do |value|
      assert_equal 200, send_json("/events/workload-enabled?workload=ledger", { "event_timestamp" => value }).status
    end
    sets = polled(poll)

    assert_equal 2, sets.length
    sets.each { |claims| assert_kind_of Integer, event_of(claims)[1]["event_timestamp"] }
  end
end
