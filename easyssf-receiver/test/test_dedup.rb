# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"

# InMemorySsfJtiDedupStoreTests of the Java library, receiver/dedup_test.go of the Go port,
# tests/test_dedup.py of the Python port.
class DedupTest < Minitest::Test
  # A clock moved by hand.
  # TODO: use EasySsf::Testing::ManualClock
  class ManualClock
    def initialize(now = Time.at(1_700_000_000).utc)
      @now = now
    end

    def call
      @now
    end

    def advance(seconds)
      @now += seconds
    end
  end

  def token(jti)
    event_token = EasySsf::EventToken.from_claims(
      { "jti" => jti, "iss" => "https://t.example", "iat" => 1, "events" => { "e" => {} } }
    )

    refute_nil event_token
    event_token
  end

  # Claims and returns the state.
  def claim_state(store, set)
    store.claim(set).state
  end

  def test_claim_in_progress_processed_forget
    store = EasySsf::InMemoryJtiDedupStore.new(10)
    set = token("1")
    claim = store.claim(set)

    assert_same EasySsf::JtiClaimState::GRANTED, claim.state, "first claim is granted"
    assert_predicate claim, :granted?
    assert_same EasySsf::JtiClaimState::IN_PROGRESS, claim_state(store, set), "second claim is in progress"
    assert_same true, store.processed(set, claim)
    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, set), "processed"
    # forgetting a processed SET does nothing: only an in-progress claim is forgotten
    store.forget(set, claim)

    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, set), "still processed"
    other = token("2")
    claim = store.claim(other)
    store.forget(other, claim)

    assert_same EasySsf::JtiClaimState::GRANTED, claim_state(store, other), "forgotten SET is claimed anew"
    assert_equal 2, store.size
  end

  def test_abandoned_claim_is_taken_over_after_the_lease
    clock = ManualClock.new
    store = EasySsf::InMemoryJtiDedupStore.new(10, lease: 60, clock: clock)
    set = token("1")
    first = store.claim(set)
    clock.advance(59)

    assert_same EasySsf::JtiClaimState::IN_PROGRESS, claim_state(store, set), "within the lease"
    clock.advance(2)
    second = store.claim(set)

    assert_same EasySsf::JtiClaimState::GRANTED, second.state, "taken over"
    refute_equal first.token, second.token, "with a token of its own"
  end

  def test_late_holder_can_neither_complete_nor_forget_the_claim_taken_over_from_it
    clock = ManualClock.new
    store = EasySsf::InMemoryJtiDedupStore.new(10, lease: 60, clock: clock)
    set = token("1")
    first = store.claim(set)
    clock.advance(61)
    second = store.claim(set)

    assert_same false, store.processed(set, first), "the first does not record, nor acknowledge"
    assert_same EasySsf::JtiClaimState::IN_PROGRESS, claim_state(store, set), "still held by the second"
    store.forget(set, first)

    assert_same EasySsf::JtiClaimState::IN_PROGRESS, claim_state(store, set), "still held by the second"
    assert_nil store.renew(set, first), "the first cannot renew"
    assert_same true, store.processed(set, second)
    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, set), "the second completes"
  end

  def test_renewed_claim_outlives_the_lease
    clock = ManualClock.new
    store = EasySsf::InMemoryJtiDedupStore.new(10, lease: 60, clock: clock)
    set = token("1")
    claim = store.claim(set)
    clock.advance(40)
    renewed = store.renew(set, claim)

    refute_nil renewed, "renewed"
    clock.advance(40)

    assert_same EasySsf::JtiClaimState::IN_PROGRESS, claim_state(store, set), "the renewed claim holds"
    store.processed(set, renewed)

    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, set), "processed"
  end

  def test_success_of_an_evicted_claim_is_recorded
    store = EasySsf::InMemoryJtiDedupStore.new(2)
    first = token("1")
    claim = store.claim(first)
    store.claim(token("2"))
    store.claim(token("3"))

    assert_equal 2, store.size, "bounded"
    assert_same EasySsf::JtiClaimState::GRANTED, claim_state(store, first), "evicted: claimed anew"
    claim2 = store.claim(token("4"))
    store.claim(token("5"))
    store.processed(token("4"), claim2)

    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, token("4")),
                "the success of an evicted claim is recorded"
    # the original claim of the first SET was evicted and re-claimed: the old token does not hold
    store.processed(first, claim)

    assert_equal 2, store.size, "bounded"
  end

  def test_capacity_evicts_the_oldest_entry
    store = EasySsf::InMemoryJtiDedupStore.new(3)
    %w[1 2 3].each do |jti|
      claim = store.claim(token(jti))
      store.processed(token(jti), claim)
    end

    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, token("1")), "processed"
    claim = store.claim(token("4"))
    store.processed(token("4"), claim)

    assert_equal 3, store.size, "bounded"
    assert_same EasySsf::JtiClaimState::GRANTED, claim_state(store, token("1")), "the oldest was evicted"
  end

  # Ruby only: the store is shared between threads, of which exactly one is granted a SET.
  def test_one_of_many_threads_is_granted_the_claim
    store = EasySsf::InMemoryJtiDedupStore.new(100)
    sets = Array.new(20) { |i| token(i.to_s) }
    claims = Array.new(8) { Thread.new { sets.map { |set| store.claim(set) } } }.flat_map(&:value)

    assert_equal 20, claims.count(&:granted?)
    assert_equal 20, claims.select(&:granted?).map(&:token).uniq.size
    assert_equal(140, claims.count { |claim| claim.state.equal?(EasySsf::JtiClaimState::IN_PROGRESS) })
    assert_equal 20, store.size
  end

  # Ruby only: the defaults of the constructor and of a claim.
  def test_defaults
    assert_equal 60, EasySsf::DEFAULT_DEDUP_LEASE
    assert_match(/capacity=1 lease=60 size=0/, EasySsf::InMemoryJtiDedupStore.new(0, lease: -1).inspect)
    assert_equal 0, EasySsf::JtiClaim.new(state: :processed).token
    refute_predicate EasySsf::JtiClaim.new(state: EasySsf::JtiClaimState::IN_PROGRESS), :granted?
    assert_nil EasySsf::NoopMetrics.new.set_received(nil, EasySsf::DeliveryMethod::PUSH, EasySsf::SetOutcome::HANDLED)
  end

  # Ruby only, not in the other suites: the entries are keyed by the issuer and the jti as a
  # pair, where the joined text of EventToken#idempotency_key is the same for both SETs.
  def test_sets_of_two_issuers_that_share_an_idempotency_key_are_told_apart
    of = lambda do |issuer, jti|
      EasySsf::EventToken.from_claims({ "jti" => jti, "iss" => issuer, "iat" => 1, "events" => { "e" => {} } })
    end
    one = of.call("https://t.example/a", "b::c")
    other = of.call("https://t.example/a::b", "c")

    assert_equal one.idempotency_key, other.idempotency_key
    store = EasySsf::InMemoryJtiDedupStore.new(10)

    assert store.processed(one, store.claim(one))
    assert_same EasySsf::JtiClaimState::GRANTED, claim_state(store, other), "skipped as the SET of another issuer"
    assert_same EasySsf::JtiClaimState::PROCESSED, claim_state(store, one)
    assert_equal 2, store.size
  end
end
