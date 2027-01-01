# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# The lock the streams of a transmitter are changed under, in one process.
# +tests/test_lock.py+ of the Python port, without the lock in a table of a database; the tests
# of the rules across the streams of a receiver of +SsfStreamRulesTests+ of the Java proof of
# concept. Where Python asks from several tasks, threads ask here.
class TransmitterLockTest < Minitest::Test
  include TransmitterSupport

  LEASE = 30
  NAME = EasySsf::Transmitting.streams_lock_name(ISSUER)

  def test_lock_is_held_by_one_holder_until_it_gives_it_back
    lock = LocalTransmitterLock.new

    assert lock.try_acquire("streams", "one", LEASE)
    refute lock.try_acquire("streams", "two", LEASE)
    # the same holder may take a lock again that it has, and another lock is another lock
    assert lock.try_acquire("streams", "one", LEASE)
    assert lock.try_acquire("other", "two", LEASE)
    # who does not hold it gives nothing back
    lock.release("streams", "two")

    refute lock.try_acquire("streams", "two", LEASE)
    lock.release("streams", "one")

    assert lock.try_acquire("streams", "two", LEASE)
    refute lock.try_acquire("streams", "one", LEASE)
    [["", "one", LEASE], ["streams", "", LEASE], ["streams", "one", 0]].each do |name, holder, lease|
      error = assert_raises(ArgumentError) { lock.try_acquire(name, holder, lease) }

      assert_includes error.message, "a lock needs"
    end
  end

  def test_lock_is_free_after_its_lease_whatever_became_of_its_holder
    lock = LocalTransmitterLock.new

    assert lock.try_acquire("streams", "one", 0.001)
    sleep(0.005)

    assert lock.try_acquire("streams", "two", LEASE)
  end

  def test_of_several_that_ask_at_the_same_moment_one_gets_the_lock
    lock = LocalTransmitterLock.new
    taken = Array.new(8) { |n| Thread.new { lock.try_acquire("streams", "holder-#{n}", LEASE) } }.map(&:value)

    assert_equal ([false] * 7) + [true], taken.sort_by(&:to_s)
  end

  def test_lock_of_the_streams_is_named_as_in_the_java_library
    assert_equal "easyssf-streams:#{ISSUER}", NAME
  end

  # the streams of a transmitter

  def test_change_of_a_stream_waits_for_the_lock_and_is_refused_when_it_does_not_get_it
    fixture = new_fixture
    lock = fixture.transmitter.instance_variable_get(:@lock)

    assert lock.try_acquire(NAME, "another node", LEASE)
    release = Thread.new do
      sleep(0.05)
      lock.release(NAME, "another node")
    end
    # waits until the other node is done
    stream_id = fixture.poll_stream
    release.join

    assert lock.try_acquire(NAME, "another node", LEASE)
    fixture.transmitter.instance_variable_set(:@lock_wait, 0.03)
    body = { "stream_id" => stream_id, "status" => "paused" }
    [
      ["POST", "/streams", { "delivery" => { "method" => DeliveryMethod::POLL.uri } }],
      ["PATCH", "/streams", { "stream_id" => stream_id, "description" => "changed" }],
      ["PUT", "/streams", { "stream_id" => stream_id, "delivery" => { "method" => DeliveryMethod::POLL.uri } }],
      ["DELETE", "/streams?stream_id=#{stream_id}", nil],
      ["POST", "/status", body],
      ["POST", "/verify", { "stream_id" => stream_id }]
    ].each do |method, path, sent|
      refused = fixture.call(method, path, sent)

      assert_equal 409, refused.status, "#{method} #{path} #{refused.body}"
      assert_includes refused.body, "try again"
    end
    # what only reads is not held up
    assert_equal 200, fixture.call("GET", "/streams?stream_id=#{stream_id}").status
    assert_equal 200, fixture.call("GET", "/status?stream_id=#{stream_id}").status
    assert_equal 200, fixture.call("POST", "/poll/#{stream_id}", {}).status
    lock.release(NAME, "another node")

    assert_equal 200, fixture.call("POST", "/status", body).status
    # and the lock is given back, also by a request that was refused for another reason
    assert_equal 400, fixture.call("POST", "/status", { "stream_id" => stream_id, "status" => "asleep" }).status
    assert lock.try_acquire(NAME, "another node", LEASE)
  ensure
    # the lock of a process is one for all its transmitters, the ones of the next test included
    lock&.release(NAME, "another node")
  end

  def test_receiver_gets_one_stream_from_two_nodes_that_are_asked_at_the_same_moment
    fixture = new_fixture
    body = { "delivery" => { "method" => DeliveryMethod::POLL.uri } }
    tokens = [TOKEN, TOKEN, TOKEN, TOKEN, OTHER_TOKEN]
    answers = tokens.map { |token| Thread.new { fixture.call("POST", "/streams", body, token: token) } }.map(&:value)

    assert_equal [201, 201, 409, 409, 409], answers.map(&:status).sort
    assert_equal 1, fixture.transmitter.stream_store.of_receiver(ISSUER, "receiver").length
    assert_equal 1, fixture.transmitter.stream_store.of_receiver(ISSUER, "other").length
  end

  def test_what_is_told_of_a_verification_may_change_the_stream
    told = []
    fixture = nil
    pause = lambda do |stream|
      fixture.transmitter.set_status(stream.stream_id, StreamState::PAUSED)
      told << stream.stream_id
    end
    fixture = new_fixture(transmitter: { on_verification: pause })
    stream_id = fixture.poll_stream

    assert_equal 204, fixture.call("POST", "/verify", { "stream_id" => stream_id }).status
    assert_equal [stream_id], told
    assert_equal "paused", fixture.transmitter.status("receiver", stream_id).status
  end
end
