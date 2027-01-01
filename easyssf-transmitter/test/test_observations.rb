# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# What a tracer is handed of an event on its way through a transmitter.
# +tests/test_observations.py+ of the Python port, the tests of
# +SsfTransmitterObservationsTests+ of the Java proof of concept, against a recorder in place of
# a tracer. Left out: the push on another node, which needs an outbox in a database.
class TransmitterObservationsTest < Minitest::Test
  include TransmitterSupport

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", {})

  # Remembers what it observes, and links a push to its publication as a tracer does.
  class Tracer < EasySsf::Transmitting::NoopTransmitterObservations
    attr_reader :seen

    def initialize
      super
      @seen = []
      @spans = 0
    end

    def publish(issuer, event_type)
      @seen << ["publish", issuer, event_type]
      yield
    ensure
      @seen << ["published"]
    end

    def queued(queued_set)
      @seen << ["queued", queued_set]
      yield({ "traceparent" => "00-trace-#{@spans += 1}-01" })
    end

    def push(queued_set, carried)
      observation = EasySsf::Transmitting::PushObservation.new
      yield observation
      @seen << ["push", queued_set, carried.to_h, observation.outcome]
    end

    def sending(queued_set)
      @seen << ["send", queued_set.jti]
      yield({ "traceparent" => "00-trace-send-01", "Authorization" => "Bearer of-the-tracer", "weight" => 1 })
    end

    def of(kind)
      @seen.select { |entry| entry.first == kind }.map { |entry| entry.drop(1) }
    end
  end

  def setup
    @tracer = Tracer.new
  end

  attr_reader :tracer

  def traced(**)
    new_fixture(transmitter: { observations: tracer }, **)
  end

  def published(fixture)
    fixture.transmitter.publish(SESSION_REVOKED, USER).queued.fetch(0)[1]
  end

  def observed(stream_id, jti)
    QueuedSet.new(issuer: ISSUER, receiver: "receiver", stream_id: stream_id, jti: jti,
                  event_type: EventTypes::CAEP_SESSION_REVOKED)
  end

  def test_publication_is_observed_with_the_sets_that_are_queued_inside_it
    fixture = traced
    stream_id = fixture.push_stream
    jti = published(fixture)

    assert_equal [["publish", ISSUER, EventTypes::CAEP_SESSION_REVOKED], ["queued", observed(stream_id, jti)],
                  ["published"]], tracer.seen
    # what the tracer handed over is kept with the SET
    assert_equal({ "traceparent" => "00-trace-1-01" }, fixture.transmitter.outbox.find(ISSUER, stream_id, jti).trace)
  end

  def test_publication_that_fails_is_observed_to_its_end
    fixture = traced(max_set_size: 10)
    fixture.push_stream
    assert_raises(ArgumentError) { fixture.transmitter.publish(SESSION_REVOKED, USER) }

    assert_equal %w[publish published], tracer.seen.map(&:first)
  end

  def test_set_about_a_stream_is_queued_without_a_publication
    fixture = traced
    stream_id = fixture.poll_stream
    fixture.json("POST", "/verify", { "stream_id" => stream_id }, status: 204)

    assert_equal ["queued"], tracer.seen.map(&:first)
    assert_equal EventTypes::SSF_STREAM_VERIFICATION, tracer.of("queued")[0][0].event_type
  end

  def test_push_is_observed_with_what_was_kept_for_its_set_and_with_what_became_of_it
    fixture = traced
    stream_id = fixture.push_stream
    fixture.pusher.answer(PushOutcome::FAILED)
    jti = published(fixture)
    fixture.transmitter.drain
    fixture.clock.advance(60)
    fixture.transmitter.drain
    carried = { "traceparent" => "00-trace-1-01" }

    assert_equal [[observed(stream_id, jti), carried, "retry"], [observed(stream_id, jti), carried, "delivered"]],
                 tracer.of("push")
    # a receiver is told nothing of a trace unless that was agreed
    assert_empty tracer.of("send")
    assert_equal [{}, {}], fixture.pusher.headers
  end

  def test_receiver_whose_pushes_carry_the_trace_gets_its_headers_and_no_other_receiver_does
    registered = ReceiverRegistration.new(name: "receiver", trace_propagation: true)
    fixture = traced(registrations: [registered])
    fixture.push_stream
    jti = published(fixture)
    fixture.transmitter.drain

    assert_equal [[jti]], tracer.of("send")
    # names and values that are strings, and nothing else
    assert_equal [{ "traceparent" => "00-trace-send-01", "Authorization" => "Bearer of-the-tracer" }],
                 fixture.pusher.headers
    assert fixture.transmitter.receiver_registration("receiver").trace_propagation
    # where nothing is traced the pusher is called as it always was
    untraced = new_fixture(registrations: [registered])
    untraced.push_stream
    untraced.transmitter.publish(SESSION_REVOKED, USER)

    assert_equal 1, untraced.transmitter.drain
    assert_equal [{}], untraced.pusher.headers
  end

  def test_headers_of_a_tracer_do_not_replace_what_the_request_of_a_push_is
    sent = []
    stubs = Faraday::Adapter::Test::Stubs.new
    stubs.post(PUSH_URL) do |env|
      sent << env.request_headers.to_h.transform_keys(&:downcase)
      [202, {}, ""]
    end
    pusher = HttpSetPusher.new(Faraday.new { |connection| connection.adapter(:test, stubs) })
    headers = { "traceparent" => "00-trace-01", "authorization" => "Bearer of-the-tracer",
                "Content-Type" => "text/plain" }

    assert_same PushOutcome::DELIVERED, pusher.push(PUSH_URL, "Bearer push-secret", "a.b.c", headers: headers).outcome
    assert_same PushOutcome::DELIVERED, pusher.push(PUSH_URL, nil, "a.b.c", headers: headers).outcome
    assert_same PushOutcome::DELIVERED, pusher.push(PUSH_URL, "Bearer push-secret", "a.b.c").outcome
    assert_equal(["00-trace-01", "00-trace-01", nil], sent.map { |request| request["traceparent"] })
    assert_equal(["Bearer push-secret", nil, "Bearer push-secret"], sent.map { |request| request["authorization"] })
    assert_equal(["application/secevent+jwt"] * 3, sent.map { |request| request["content-type"] })
  end
end
