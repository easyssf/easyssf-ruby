# frozen_string_literal: true

require "test_helper"
require "transmitter_support"

# Who may operate a transmitter: the authorizer that is asked before the administration of the
# streams and of the outbox does or returns anything. +tests/test_authorization.py+ of the
# Python port, the tests of +SsfTransmitterAuthorizer+ in +SsfTransmitterAuthorizerTests+ of the
# Java proof of concept. Where Python starts a task, a thread is started here.
class TransmitterAuthorizationTest < Minitest::Test
  include TransmitterSupport

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", {})
  Operation = EasySsf::Transmitting::TransmitterOperation

  # An authorizer that allows what a test says, and remembers what it was asked.
  class Recording
    attr_reader :allowed, :asked

    def initialize(*allowed)
      @allowed = allowed
      @asked = []
    end

    def call(operation, context)
      @asked << [operation, context]
      raise EasySsf::Transmitting::AccessDeniedError, operation unless @allowed.include?(operation)
    end
  end

  # What a framework of an application raises.
  class UnauthorizedError < StandardError; end

  def guarded(*allowed)
    @authorizer = Recording.new(*allowed)
    new_fixture(transmitter: { authorizer: @authorizer })
  end

  attr_reader :authorizer

  def context(receiver = nil, stream_id = nil)
    AuthorizationContext.new(issuer: ISSUER, receiver: receiver, stream_id: stream_id)
  end

  def denied(&)
    assert_raises(AccessDeniedError, &)
  end

  # what must not happen

  def test_caller_that_is_not_allowed_changes_no_stream_and_sees_none
    fixture = guarded
    stream_id = fixture.push_stream
    streams = fixture.transmitter.stream_administration
    [
      [Operation::STREAM_READ, -> { streams.streams }, nil],
      [Operation::STREAM_READ, -> { streams.find(stream_id) }, stream_id],
      [Operation::STREAM_STATUS, -> { streams.update_status(stream_id, StreamState::DISABLED) }, stream_id],
      [Operation::STREAM_DELETE, -> { streams.delete_stream(stream_id) }, stream_id],
      [Operation::STREAM_VERIFY, -> { streams.send_verification(stream_id) }, stream_id],
      [Operation::STREAM_EXPIRE, -> { streams.expire_inactive_streams }, nil]
    ].each do |operation, call, about|
      assert_same operation, denied(&call).operation
      # asked with the receiver of the stream where the operation is about one
      assert_equal [operation, context(about.nil? ? nil : "receiver", about)], authorizer.asked.last
    end
    # nothing happened
    assert_same StreamState::ENABLED, fixture.transmitter.stream_store.find(ISSUER, stream_id).state
    assert_empty fixture.transmitter.outbox.all(ISSUER)
  end

  def test_caller_that_is_not_allowed_changes_no_entry_of_the_outbox_and_sees_none
    fixture = guarded
    stream_id = fixture.push_stream
    fixture.pusher.answer(PushOutcome::REFUSED)
    jti = fixture.transmitter.publish(SESSION_REVOKED, USER).queued.fetch(0)[1]
    fixture.transmitter.drain
    outbox = fixture.transmitter.outbox_administration
    ids = [[stream_id, jti]]
    [
      [Operation::OUTBOX_READ, -> { outbox.counts(true) }],
      [Operation::OUTBOX_READ, -> { outbox.entries(true, EntryStatus::DEAD_LETTER, 10) }],
      [Operation::OUTBOX_READ, -> { outbox.dead_letters(true, 10) }],
      [Operation::OUTBOX_RETRY, -> { outbox.retry(true, ids) }],
      [Operation::OUTBOX_DELETE, -> { outbox.delete(true, ids) }]
    ].each do |operation, call|
      assert_same operation, denied(&call).operation
      assert_equal [operation, context], authorizer.asked.last
    end
    # one entry is asked about with its receiver and its stream
    denied { outbox.entry(stream_id, jti) }

    assert_equal [Operation::OUTBOX_READ, context("receiver", stream_id)], authorizer.asked.last
    # nothing happened
    assert_same EntryStatus::DEAD_LETTER, fixture.transmitter.outbox.find(ISSUER, stream_id, jti).status
  end

  def test_caller_that_may_not_look_does_not_learn_whether_a_stream_or_an_entry_is_there
    fixture = guarded
    streams = fixture.transmitter.stream_administration
    # refused as for one that is there, and not answered with "there is none"
    denied { streams.find("unknown") }

    assert_equal [Operation::STREAM_READ, context(nil, "unknown")], authorizer.asked.last
    denied { streams.update_status("unknown", StreamState::PAUSED) }
    denied { streams.delete_stream("unknown") }
    denied { streams.send_verification("unknown") }
    denied { fixture.transmitter.outbox_administration.entry("unknown", "unknown") }

    assert_equal [Operation::OUTBOX_READ, context], authorizer.asked.last
  end

  def test_caller_that_may_read_may_not_change
    fixture = guarded(Operation::STREAM_READ, Operation::OUTBOX_READ)
    stream_id = fixture.poll_stream
    streams = fixture.transmitter.stream_administration

    assert_equal [stream_id], streams.streams.map(&:stream_id)
    assert_equal "receiver", streams.find(stream_id).receiver
    assert_empty fixture.transmitter.outbox_administration.counts(false)
    denied { streams.update_status(stream_id, StreamState::PAUSED) }
    denied { fixture.transmitter.outbox_administration.delete(false, []) }

    assert authorizer.allowed.all?(&:read?)
  end

  def test_what_the_authorizer_raises_reaches_the_caller_as_it_is
    # the error of the framework of the application
    of_the_framework = ->(operation, _context) { raise UnauthorizedError, operation.to_s }
    fixture = new_fixture(transmitter: { authorizer: of_the_framework })
    error = assert_raises(UnauthorizedError) { fixture.transmitter.stream_administration.streams }

    assert_equal "stream:read", error.message
    error = assert_raises(UnauthorizedError) { fixture.transmitter.outbox_administration.counts(true) }

    assert_equal "outbox:read", error.message
  end

  def test_what_is_run_as_the_application_ends_with_its_block
    fixture = guarded
    streams = fixture.transmitter.stream_administration
    Transmitting.as_system { Transmitting.as_system { assert_empty streams.streams } }
    denied { streams.streams }
    error = assert_raises(RuntimeError) { Transmitting.as_system { raise "failed" } }

    assert_equal "failed", error.message
    denied { streams.streams }
    # a thread that was started before is not the application's, nor is one started inside
    started = Queue.new
    another_caller = Thread.new do
      started.pop
      streams.streams
    end
    another_caller.report_on_exception = false
    Transmitting.as_system do
      started << true
      denied { another_caller.value }
    end

    assert_equal 3, authorizer.asked.length
  end

  # what must happen

  def test_everything_is_allowed_where_the_application_names_no_authorizer
    fixture = new_fixture
    stream_id = fixture.poll_stream
    streams = fixture.transmitter.stream_administration

    assert_equal [stream_id], streams.streams.map(&:stream_id)
    assert_nil streams.find("unknown")
    assert_nil ALLOW_ALL.call(Operation::STREAM_DELETE, context)
    assert_empty OutboxAdministration.new(fixture.transmitter.outbox, ISSUER).counts(false)
    refute_nil StreamAdministration.new(fixture.transmitter).find(stream_id)
  end

  def test_operator_pauses_verifies_and_deletes_a_stream
    fixture = guarded(*Operation.values)
    stream_id = fixture.poll_stream
    streams = fixture.transmitter.stream_administration
    status = streams.update_status(stream_id, StreamState::PAUSED, reason: "maintenance")

    assert_equal %w[paused maintenance], [status.status, status.reason]
    # the receiver is told, with the one event a paused stream still gets
    sets = fixture.poll(stream_id)["sets"]

    assert_equal 1, sets.length
    fixture.poll(stream_id, { "maxEvents" => 0, "ack" => sets.keys })
    # a stream that has the status already is left as it is, and no event is sent
    again = streams.update_status(stream_id, StreamState::PAUSED, reason: "another reason")

    assert_equal %w[paused maintenance], [again.status, again.reason]
    assert_empty fixture.poll(stream_id)["sets"]
    streams.update_status(stream_id, StreamState::ENABLED)
    fixture.poll(stream_id, { "maxEvents" => 0, "ack" => fixture.poll(stream_id)["sets"].keys })
    # a verification nobody asked for
    streams.send_verification(stream_id)
    entries = fixture.transmitter.outbox.of_stream(ISSUER, stream_id, EntryStatus::PENDING)

    assert_equal [EventTypes::SSF_STREAM_VERIFICATION], entries.map(&:event_type)
    assert_empty streams.expire_inactive_streams
    streams.delete_stream(stream_id)

    assert_nil streams.find(stream_id)
    assert_empty fixture.transmitter.outbox.of_stream(ISSUER, stream_id)
    assert_equal 404, fixture.call("GET", "/streams?stream_id=#{stream_id}").status
    assert_raises(KeyError) { streams.delete_stream(stream_id) }
    assert_raises(KeyError) { streams.update_status(stream_id, StreamState::PAUSED) }
    assert_raises(KeyError) { streams.send_verification(stream_id) }
    assert_equal Operation.values.select { |operation| operation.resource == "stream" }.sort_by(&:to_s),
                 authorizer.asked.map(&:first).uniq.sort_by(&:to_s)
  end

  def test_what_the_application_does_itself_is_not_asked_about
    fixture = guarded
    stream_id = fixture.poll_stream
    # the methods of the transmitter an application calls from its own code
    fixture.transmitter.set_status(stream_id, StreamState::PAUSED)
    fixture.transmitter.verify_stream(stream_id)

    assert_empty fixture.transmitter.expire_inactive_streams
    # what a receiver does with its own stream is its authenticator's to decide
    assert_equal 200, fixture.call("GET", "/streams?stream_id=#{stream_id}").status
    # and a job of the application that goes through the administration says so
    Transmitting.as_system do
      fixture.transmitter.stream_administration.delete_stream(stream_id)

      assert_empty fixture.transmitter.outbox_administration.counts(false)
    end

    assert_empty authorizer.asked
  end

  def test_operation_is_an_action_on_a_kind_of_thing
    assert_equal %w[stream:read stream:status stream:delete stream:verify stream:expire outbox:read outbox:retry
                    outbox:delete], Operation.values.map(&:to_s)
    delete = Operation::STREAM_DELETE

    assert_equal ["stream", "delete", false], [delete.resource, delete.action, delete.read?]
    assert_equal [Operation::STREAM_READ, Operation::OUTBOX_READ], Operation.values.select(&:read?)
    assert_equal "stream:delete is not allowed", AccessDeniedError.new(delete).message
  end
end
