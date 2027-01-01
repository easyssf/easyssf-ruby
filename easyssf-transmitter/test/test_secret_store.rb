# frozen_string_literal: true

require "stringio"
require "test_helper"
require "transmitter_support"

# Where the header a receiver wants on its pushes is kept: a stream has what stands for it, and
# the header is asked for right before a push. +tests/test_secret_store.py+ of the Python port,
# the tests of +SsfSecretStore+ in +SsfSecretStoreTests+ of the Java proof of concept.
class TransmitterSecretStoreTest < Minitest::Test
  include TransmitterSupport

  USER = EasySsf::Subjects.iss_sub(ISSUER, "user-1").freeze
  SESSION_REVOKED = EasySsf::Caep::Event.of("CaepSessionRevoked", {})
  PUSH = { "method" => EasySsf::PUSH_URI, "endpoint_url" => PUSH_URL }.freeze

  # What a vault that is away raises: its message names its address and its token.
  class VaultAway < StandardError
    def initialize
      super("https://vault.internal:8200 is away, token hvs.s3cr3t")
    end
  end

  # Keeps secrets by a path a test can read, and fails where a test says so.
  class Vault
    include EasySsf::Transmitting::SecretStore

    attr_reader :secrets, :failing, :calls

    def initialize
      @secrets = {}
      @failing = []
      @calls = []
      @version = 0
    end

    def store(context, secret)
      @calls << ["store", context, secret]
      raise VaultAway if @failing.include?("store")

      reference = "vault:#{context.receiver}/#{context.stream_id}##{@version += 1}"
      @secrets[reference] = secret
      reference
    end

    def resolve(context, reference)
      @calls << ["resolve", context, reference]
      raise VaultAway if @failing.include?("resolve")

      @secrets[reference]
    end

    def delete(context, reference)
      @calls << ["delete", context, reference]
      raise VaultAway if @failing.include?("delete")

      @secrets.delete(reference)
      nil
    end
  end

  def setup
    @vault = Vault.new
  end

  attr_reader :vault

  def with_vault(**)
    new_fixture(transmitter: { secret_store: vault }, **)
  end

  def reference_of(fixture, stream_id)
    fixture.transmitter.stream_store.find(ISSUER, stream_id).request.delivery.authorization_header
  end

  # The stream and the jti of the one SET a publication queued, after a drain.
  def publish(fixture)
    queued = fixture.transmitter.publish(SESSION_REVOKED, USER).queued

    assert_equal 1, queued.length
    fixture.transmitter.drain
    queued.first
  end

  def with_header(header)
    { "delivery" => PUSH.merge("authorization_header" => header) }
  end

  # Has the store of the streams fail for the time of the block.
  def failing_to_save(streams)
    streams.define_singleton_method(:save) { |_stream| raise "the database is away" }
    yield
  ensure
    streams.singleton_class.send(:remove_method, :save)
  end

  # what must not happen

  def test_set_is_not_pushed_without_the_header_its_receiver_asked_for
    fixture = with_vault
    stream_id = fixture.push_stream(header: "Bearer push-secret")
    vault.failing << "resolve"
    queued = publish(fixture)

    assert_empty fixture.pusher.pushed
    entry = fixture.transmitter.outbox.find(ISSUER, *queued)

    # tried again later: where secrets are kept may be away for a moment
    assert_same EntryStatus::PENDING, entry.status
    assert_equal 1, entry.attempts
    # named by its class: the message of a vault may name its address and its token
    assert_equal "the authorization of the push could not be had: #{Uris.type_name(VaultAway.new)}", entry.last_error
    refute_includes entry.last_error, "hvs.s3cr3t"
    # the secret is gone: not pushed either
    vault.failing.clear
    vault.secrets.clear
    fixture.clock.advance(OutboxSettings.new.backoff[0])
    fixture.transmitter.drain

    assert_empty fixture.pusher.pushed
    entry = fixture.transmitter.outbox.find(ISSUER, *queued)

    assert_equal 2, entry.attempts
    assert_equal "the authorization of the push could not be had: it is gone", entry.last_error
    refute_nil reference_of(fixture, stream_id)
  end

  def test_stream_is_not_created_when_its_secret_cannot_be_put_away
    fixture = with_vault
    vault.failing << "store"
    assert_raises(VaultAway) { fixture.call("POST", "/streams", with_header("Bearer push-secret")) }

    assert_empty fixture.transmitter.stream_store.all(ISSUER)
    # and the lock of the streams is given back
    vault.failing.clear

    assert_equal 201, fixture.call("POST", "/streams", with_header("Bearer push-secret")).status
  end

  def test_secret_of_a_stream_that_was_not_created_or_changed_is_removed_again
    fixture = with_vault
    streams = fixture.transmitter.stream_store

    failing_to_save(streams) do
      assert_raises(RuntimeError) { fixture.call("POST", "/streams", with_header("Bearer push-secret")) }
    end

    # no stream, no secret
    assert_empty vault.secrets
    assert_equal %w[store delete], vault.calls.map(&:first)
    stream_id = fixture.push_stream(header: "Bearer first")
    first = reference_of(fixture, stream_id)

    failing_to_save(streams) do
      assert_raises(RuntimeError) do
        fixture.call("PATCH", "/streams", with_header("Bearer second").merge("stream_id" => stream_id))
      end
    end

    # the stream stays as it was, with the secret it had
    assert_equal({ first => "Bearer first" }, vault.secrets)
    assert_equal first, reference_of(fixture, stream_id)
  end

  def test_secret_that_cannot_be_removed_keeps_no_stream_from_being_deleted
    log = StringIO.new
    fixture = new_fixture(transmitter: { secret_store: vault, logger: Logger.new(log, level: Logger::WARN) })
    stream_id = fixture.push_stream(header: "Bearer push-secret")
    vault.failing << "delete"

    assert_equal 204, fixture.call("DELETE", "/streams?stream_id=#{stream_id}").status
    assert_nil fixture.transmitter.stream_store.find(ISSUER, stream_id)
    warnings = log.string.lines.grep(/secret/)

    assert_equal 1, warnings.length
    assert_includes warnings.first, "Could not remove the secret of stream #{stream_id} of receiver receiver: " \
                                    "#{Uris.type_name(VaultAway.new)}"
    refute_includes log.string, "hvs.s3cr3t"
  end

  def test_store_that_returns_no_reference_is_refused
    forgetful = Class.new(PlainSecretStore) { def store(_context, _secret) = "" }.new
    fixture = new_fixture(transmitter: { secret_store: forgetful })
    error = assert_raises(ArgumentError) { fixture.call("POST", "/streams", with_header("Bearer push-secret")) }

    assert_includes error.message, "reference"
    assert_empty fixture.transmitter.stream_store.all(ISSUER)
  end

  def test_secret_belongs_to_a_stream_of_a_receiver_of_a_transmitter
    [["", "receiver", "s1"], [ISSUER, "", "s1"], [ISSUER, "receiver", ""]].each do |issuer, receiver, stream_id|
      error = assert_raises(ArgumentError) do
        SecretContext.new(issuer: issuer, receiver: receiver, stream_id: stream_id)
      end

      assert_includes error.message, "must not be empty"
    end
  end

  # what must happen

  def test_stream_is_kept_with_what_stands_for_the_header_and_pushed_with_the_header
    fixture = with_vault
    stream_id = fixture.push_stream(header: "Bearer push-secret")
    context = SecretContext.new(issuer: ISSUER, receiver: "receiver", stream_id: stream_id)
    reference = reference_of(fixture, stream_id)

    assert_equal "vault:receiver/#{stream_id}#1", reference
    assert_equal({ reference => "Bearer push-secret" }, vault.secrets)
    # a receiver that reads its stream is shown neither
    assert_equal PUSH, fixture.json("GET", "/streams?stream_id=#{stream_id}")["delivery"]
    publish(fixture)

    assert_equal([[PUSH_URL, "Bearer push-secret"]], fixture.pusher.pushed.map { |pushed| pushed.first(2) })
    assert_equal [["store", context, "Bearer push-secret"], ["resolve", context, reference]], vault.calls
  end

  def test_header_is_replaced_kept_or_dropped_as_a_change_of_the_stream_says
    fixture = with_vault
    stream_id = fixture.push_stream(header: "Bearer first")
    first = reference_of(fixture, stream_id)
    # a change that names no delivery keeps the delivery, with what stands for its header
    fixture.json("PATCH", "/streams", { "stream_id" => stream_id, "description" => "changed" })

    assert_equal first, reference_of(fixture, stream_id)
    assert_equal({ first => "Bearer first" }, vault.secrets)
    # one that names a delivery brings its header: the one before is not needed any more
    fixture.json("PATCH", "/streams", with_header("Bearer second").merge("stream_id" => stream_id))
    second = reference_of(fixture, stream_id)

    refute_equal first, second
    assert_equal({ second => "Bearer second" }, vault.secrets)
    publish(fixture)

    assert_equal "Bearer second", fixture.pusher.pushed.last[1]
    # or none
    fixture.json("PUT", "/streams", { "stream_id" => stream_id, "delivery" => PUSH, "events_requested" => EVENTS })

    assert_nil reference_of(fixture, stream_id)
    assert_empty vault.secrets
    publish(fixture)

    assert_nil fixture.pusher.pushed.last[1]
  end

  def test_secret_goes_with_its_stream
    fixture = with_vault(inactivity_timeout: 60, inactivity_action: "delete")
    stream_id = fixture.push_stream(header: "Bearer first")
    # a stream that is polled from now on has no header
    fixture.json("PUT", "/streams", { "stream_id" => stream_id, "delivery" => { "method" => POLL_URI } })

    assert_empty vault.secrets
    fixture.json("PUT", "/streams", with_header("b").merge("stream_id" => stream_id))

    assert_equal 1, vault.secrets.length
    assert_equal 204, fixture.call("DELETE", "/streams?stream_id=#{stream_id}").status
    assert_empty vault.secrets
    # deleted by whoever operates the transmitter, and by the transmitter itself
    operated = fixture.push_stream(header: "Bearer second")
    fixture.transmitter.stream_administration.delete_stream(operated)

    assert_empty vault.secrets
    fixture.push_stream(header: "Bearer third")
    fixture.clock.advance(60)

    assert_equal 1, fixture.transmitter.expire_inactive_streams.length
    assert_empty vault.secrets
  end

  def test_secret_stays_with_the_stream_in_clear_text_by_default
    fixture = new_fixture
    stream_id = fixture.push_stream(header: "Bearer push-secret")

    assert_equal "Bearer push-secret", reference_of(fixture, stream_id)
    # the same header again is the same reference: nothing is removed
    fixture.json("PATCH", "/streams", with_header("Bearer push-secret").merge("stream_id" => stream_id))
    publish(fixture)

    assert_equal "Bearer push-secret", fixture.pusher.pushed.last[1]
    fixture.transmitter.set_status(stream_id, StreamState::PAUSED)
    plain = PlainSecretStore.new
    context = SecretContext.new(issuer: ISSUER, receiver: "receiver", stream_id: stream_id)

    assert_equal %w[s s], [plain.store(context, "s"), plain.resolve(context, "s")]
    assert_nil plain.delete(context, "s")
  end
end
