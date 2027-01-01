# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The outbox as whoever operates a transmitter sees it: what waits, what was given up, and what
# is queued anew or removed. +tests/test_administration.py+ of the Python port, the tests of
# +SsfOutboxAdministration+ in +SsfPushDeliveryTests+ of the Java proof of concept.
class TransmitterAdministrationTest < Minitest::Test
  include TransmitterSupport
  include EasySsf::Testing::Waiting

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", {})
  UNKNOWN = %w[unknown unknown].freeze

  def setup
    @fixture = new_fixture
    @administration = @fixture.transmitter.outbox_administration
  end

  attr_reader :fixture, :administration

  # The stream and the jti of the SET a publication queued, after a drain.
  def publish
    queued = fixture.transmitter.publish(SESSION_REVOKED, USER).queued
    fixture.transmitter.drain
    queued.first
  end

  # what must not happen

  def test_entry_that_still_waits_or_is_of_another_transmitter_or_kind_is_not_queued_anew
    fixture.push_stream
    fixture.pusher.answer(PushOutcome::FAILED)
    waiting = publish

    assert_equal 0, administration.retry(true, [waiting, UNKNOWN])
    entry = administration.entry(*waiting)

    # what failed once still has its attempt and its time
    assert_equal 1, entry.attempts
    refute_nil entry.next_attempt_at
    fixture.pusher.answer(PushOutcome::REFUSED)
    fixture.clock.advance(60)
    fixture.transmitter.drain

    # a pushed entry is none of the polled ones
    assert_equal 0, administration.retry(false, [waiting])
    assert_equal 0, administration.delete(false, [waiting])
    # and the administration of another transmitter on the same outbox does not see it
    other = OutboxAdministration.new(fixture.transmitter.outbox, "https://idp.example/t2")

    assert_nil other.entry(*waiting)
    assert_equal [0, 0], [other.retry(true, [waiting]), other.delete(true, [waiting])]
    assert_empty other.counts(true)
    assert_equal({ EntryStatus::DEAD_LETTER => 1 }, administration.counts(true))
    error = assert_raises(ArgumentError) { OutboxAdministration.new(fixture.transmitter.outbox, "") }

    assert_includes error.message, "issuer"
  end

  # what an operator sees and does

  def test_outbox_is_counted_by_status_and_listed_oldest_first
    fixture.push_stream
    delivered = publish
    refused = Array.new(2) do
      fixture.pusher.answer(PushOutcome::REFUSED)
      publish.tap { fixture.clock.advance(1) }
    end

    assert_equal({ EntryStatus::DELIVERED => 1, EntryStatus::DEAD_LETTER => 2 }, administration.counts(true))
    assert_empty administration.counts(false)
    dead = administration.dead_letters(true, 10)

    assert_equal(refused, dead.map { |entry| [entry.stream_id, entry.jti] })
    dead.each do |entry|
      assert_same DeadLetterCause::HANDLER, entry.cause
      refute_nil entry.last_error
    end

    assert_equal [refused[0][1]], administration.dead_letters(true, 1).map(&:jti)
    assert_empty administration.dead_letters(true, 0)
    assert_equal [delivered[1]], administration.entries(true, EntryStatus::DELIVERED, 10).map(&:jti)
  end

  def test_set_that_is_queued_anew_by_its_operator_is_pushed_at_once
    fixture.push_stream
    fixture.pusher.answer(PushOutcome::REFUSED)
    refused = publish

    assert_equal({ EntryStatus::DEAD_LETTER => 1 }, administration.counts(true))
    fixture.transmitter.start
    begin
      # nothing is queued anew: nothing is pushed
      assert_equal 0, administration.retry(true, [UNKNOWN])
      assert_equal 1, fixture.pusher.pushed.length
      # no SET, no change of a stream and no tick in between
      assert_equal 1, administration.retry(true, [refused, refused])
      eventually { fixture.pusher.pushed.length == 2 }
      eventually { administration.counts(true) == { EntryStatus::DELIVERED => 1 } }
    ensure
      fixture.transmitter.stop
    end
    entry = administration.entry(*refused)

    assert_equal 0, entry.attempts
    assert_nil entry.cause
    assert_nil entry.last_error
    assert_equal fixture.pusher.pushed[0][2], fixture.pusher.pushed[1][2]
  end

  def test_set_that_was_given_up_has_all_its_attempts_again_when_it_is_queued_anew
    fixture.push_stream
    9.times { fixture.pusher.answer(PushOutcome::FAILED) }
    given_up = publish
    8.times do
      fixture.clock.advance(2 * 86_400)
      fixture.transmitter.drain
    end
    entry = administration.entry(*given_up)

    assert_same DeadLetterCause::ATTEMPTS_EXHAUSTED, entry.cause
    assert_equal 9, entry.attempts
    assert_equal 1, administration.retry(true, [given_up])
    fixture.pusher.answer(PushOutcome::FAILED)
    fixture.transmitter.drain
    entry = administration.entry(*given_up)

    assert_same EntryStatus::PENDING, entry.status
    assert_equal 1, entry.attempts
    # as if just queued: it is not given up for the age it had
    assert_equal fixture.clock.call, entry.queued_at
    assert_nil entry.settled_at
  end

  def test_polled_set_that_is_queued_anew_is_there_for_the_next_poll
    stream_id = fixture.poll_stream
    fixture.transmitter.publish(SESSION_REVOKED, USER)
    jti = fixture.poll(stream_id)["sets"].keys.fetch(0)

    assert_empty fixture.poll(stream_id, { "ack" => [jti] })["sets"]
    assert_equal({ EntryStatus::DELIVERED => 1 }, administration.counts(false))
    assert_equal 1, administration.retry(false, [[stream_id, jti]])
    assert_equal [jti], fixture.poll(stream_id)["sets"].keys
  end

  def test_entries_are_removed_for_good_whatever_their_status
    fixture.push_stream
    delivered = publish
    fixture.pusher.answer(PushOutcome::FAILED)
    waiting = publish

    assert_equal 2, administration.delete(true, [delivered, waiting, UNKNOWN])
    assert_empty administration.counts(true)
    fixture.clock.advance(86_400)

    assert_equal 0, fixture.transmitter.drain
    assert_equal 2, fixture.pusher.pushed.length
  end

  def test_administration_of_a_transmitter_is_the_one_of_its_issuer
    other = new_fixture(issuer: "https://idp.example/t7")

    assert_equal "https://idp.example/t7", other.transmitter.outbox_administration.instance_variable_get(:@issuer)
  end
end
