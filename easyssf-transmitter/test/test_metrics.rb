# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# What a transmitter tells its metrics. +tests/test_metrics.py+ of the Python port, the tests of
# +SsfTransmitterMetricsTests+ of the Java proof of concept, against a recorder in place of
# Micrometer.
class TransmitterMetricsTest < Minitest::Test
  include TransmitterSupport

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", {})
  CREDENTIAL_CHANGE = EasySsf::Caep::Event.of("CaepCredentialChange", { "change_type" => "update" })

  # Remembers what it is told, without the durations.
  class Recorder < EasySsf::Transmitting::NoopTransmitterMetrics
    attr_reader :told, :durations

    def initialize
      super
      @told = []
      @durations = []
    end

    def of(kind)
      @told.select { |entry| entry.first == kind }.map { |entry| entry.drop(1) }
    end

    def transmitter_started(issuer, outbox) = @told << ["started", issuer, outbox]
    def transmitter_stopped(issuer) = @told << ["stopped", issuer]
    def event_suppressed(issuer, receiver, reason) = @told << ["suppressed", issuer, receiver, reason]
    def verification_requested(issuer, receiver) = @told << ["verification", issuer, receiver]
    def verification_refused(issuer, receiver) = @told << ["refused", issuer, receiver]

    def event_queued(issuer, receiver, delivery_method, event_type)
      @told << ["queued", issuer, receiver, delivery_method, event_type]
    end

    def pushed(issuer, receiver, outcome, duration)
      @told << ["pushed", issuer, receiver, outcome]
      @durations << duration
    end

    def dead_lettered(issuer, receiver, delivery_method, cause)
      @told << ["dead", issuer, receiver, delivery_method, cause]
    end

    def polled(issuer, receiver, served, acknowledged, rejected)
      @told << ["polled", issuer, receiver, served, acknowledged, rejected]
    end
  end

  def setup
    @metrics = Recorder.new
  end

  attr_reader :metrics

  def recording(transmitter: {}, **)
    new_fixture(transmitter: { metrics: metrics }.merge(transmitter), **)
  end

  def test_streams_that_get_no_event_are_counted_by_reason
    fixture = recording(transmitter: { event_filter: ->(_stream, _event_type, _subject) { false } })
    stream_id = fixture.poll_stream(["CaepSessionRevoked"])
    fixture.transmitter.publish(CREDENTIAL_CHANGE, USER)
    fixture.transmitter.publish(SESSION_REVOKED, USER)
    fixture.json("POST", "/subjects/remove", { "stream_id" => stream_id, "subject" => USER }, status: 204)
    fixture.transmitter.publish(SESSION_REVOKED, USER)
    fixture.transmitter.set_status(stream_id, StreamState::DISABLED)
    fixture.transmitter.publish(SESSION_REVOKED, USER)

    assert_equal [SuppressReason::EVENT_NOT_REQUESTED, SuppressReason::FILTER, SuppressReason::SUBJECT,
                  SuppressReason::STREAM_DISABLED], metrics.of("suppressed").map(&:last)
    # the stream updated event is the only SET that was made
    assert_equal [[ISSUER, "receiver", "poll", EventTypes::SSF_STREAM_UPDATED]], metrics.of("queued")
  end

  def test_event_whose_set_is_too_large_is_counted_and_not_as_queued
    fixture = recording
    fixture.poll_stream
    large = Caep::Event.of("CaepSessionRevoked", { "reason_admin" => { "en" => "x" * Settings::DEFAULT_MAX_SET_SIZE } })
    error = assert_raises(ArgumentError) { fixture.transmitter.publish(large, USER) }

    assert_includes error.message, "max_set_size"
    assert_equal [[ISSUER, "receiver", SuppressReason::TOO_LARGE]], metrics.of("suppressed")
    assert_empty metrics.of("queued")
  end

  def test_event_published_again_under_its_key_is_counted_once
    fixture = recording
    fixture.push_stream
    2.times { fixture.transmitter.publish(SESSION_REVOKED, USER, idempotency_key: "logout-1") }

    assert_equal [[ISSUER, "receiver", "push", EventTypes::CAEP_SESSION_REVOKED]], metrics.of("queued")
    assert_equal [[ISSUER, "receiver", SuppressReason::DUPLICATE]], metrics.of("suppressed")
  end

  def test_pushes_are_counted_and_timed_by_outcome
    fixture = recording
    stream_id = fixture.push_stream
    [PushOutcome::DELIVERED, PushOutcome::RETRY_AFTER, PushOutcome::FAILED, PushOutcome::REFUSED].each do |outcome|
      fixture.pusher.answer(outcome, retry_after: outcome.equal?(PushOutcome::RETRY_AFTER) ? 1 : nil)
      fixture.transmitter.publish(SESSION_REVOKED, USER)
      fixture.transmitter.drain
      fixture.clock.advance(60)
      # what failed is delivered by the next look, so that the next push is of the next SET
      fixture.transmitter.drain
    end

    assert_equal [PushMetricOutcome::DELIVERED, PushMetricOutcome::DEFERRED, PushMetricOutcome::DELIVERED,
                  PushMetricOutcome::RETRY, PushMetricOutcome::DELIVERED, PushMetricOutcome::REFUSED],
                 metrics.of("pushed").map(&:last)
    refute metrics.durations.any?(&:negative?)
    assert_equal [[ISSUER, "receiver", "push", "handler"]], metrics.of("dead")
    # a SET whose stream is gone has nowhere to go: nothing is sent
    fixture.transmitter.publish(SESSION_REVOKED, USER)
    fixture.transmitter.stream_store.delete(ISSUER, stream_id)
    fixture.transmitter.drain

    assert_equal [ISSUER, "receiver", PushMetricOutcome::ORPHANED], metrics.of("pushed").last
    assert_equal [ISSUER, "receiver", "push", "orphaned"], metrics.of("dead").last
  end

  def test_push_to_an_endpoint_that_is_not_allowed_any_more_is_counted_as_such
    fixture = recording
    fixture.push_stream
    fixture.transmitter.publish(SESSION_REVOKED, USER)
    fixture.transmitter.instance_variable_set(:@policy, ->(_endpoint_url, _receiver) { "not any more" })
    fixture.transmitter.drain

    assert_equal [[ISSUER, "receiver", PushMetricOutcome::NOT_ALLOWED]], metrics.of("pushed")
    assert_empty fixture.pusher.pushed
  end

  def test_polls_are_counted_with_what_they_fetch_and_settle
    fixture = recording
    stream_id = fixture.poll_stream
    other = fixture.poll_stream(token: OTHER_TOKEN)
    3.times { fixture.transmitter.publish(SESSION_REVOKED, USER) }
    first, second, third = fixture.poll(stream_id)["sets"].keys
    fixture.poll(stream_id, { "ack" => [first, "unknown"], "setErrs" => { second => { "err" => "invalid_key" } } })
    fixture.poll(other, token: OTHER_TOKEN)

    assert_equal [[ISSUER, "receiver", 3, 0, 0], [ISSUER, "receiver", 1, 1, 1], [ISSUER, "other", 3, 0, 0]],
                 metrics.of("polled")
    assert_equal [[ISSUER, "receiver", "poll", "receiver_error"]], metrics.of("dead")
    refute_nil third
  end

  def test_verifications_are_counted_when_they_are_queued_and_when_they_are_refused
    fixture = recording
    stream_id = fixture.poll_stream
    fixture.json("POST", "/verify", { "stream_id" => stream_id }, status: 204)
    fixture.call("POST", "/verify", { "stream_id" => stream_id })

    assert_equal [[ISSUER, "receiver"]], metrics.of("verification")
    assert_equal [[ISSUER, "receiver"]], metrics.of("refused")
  end

  def test_transmitter_tells_when_it_starts_and_stops
    fixture = recording
    fixture.transmitter.start
    begin
      assert_equal [[ISSUER, fixture.transmitter.outbox]], metrics.of("started")
      assert_empty metrics.of("stopped")
    ensure
      fixture.transmitter.stop
    end

    assert_equal [[ISSUER]], metrics.of("stopped")
  end
end
