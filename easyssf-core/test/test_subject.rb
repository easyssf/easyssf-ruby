# frozen_string_literal: true

require "test_helper"
require "json"
require "easy_ssf"

# nil where Python has "" for an absent string, throughout.
class SubjectTest < Minitest::Test
  Claims = EasySsf::Claims
  Format = EasySsf::Format
  Subject = EasySsf::Subject
  SubjectIdentifier = EasySsf::SubjectIdentifier
  Subjects = EasySsf::Subjects

  def user_and_session(user, session)
    Subjects.complex_subject(user: user, session: session)
  end

  def test_absent_subject_is_empty
    assert_empty Subject.from_claims(nil)
    assert_empty Subject.from_claims({})
    refute_predicate Subject.from_claims(nil), :has_user?
    assert_nil Subject.from_claims(nil).session_id
  end

  def test_resolves_iss_sub
    subject = Subject.from_claims(Subjects.iss_sub("https://idp.example", "alice"))

    assert_equal "https://idp.example", subject.issuer
    assert_equal "alice", subject.sub
    assert_predicate subject, :has_user?
    refute_predicate subject, :complex?
    assert_nil subject.session_id
    refute_nil subject.identifier
    assert_equal Format::ISS_SUB, subject.identifier.format
    assert_empty subject.member_names
  end

  def test_resolves_email
    subject = Subject.from_claims(Subjects.email("alice@example.com"))

    assert_equal "alice@example.com", subject.email
    assert_nil subject.sub
    assert_predicate subject, :has_user?
  end

  def test_simple_opaque_subject_is_neither_user_nor_session
    subject = Subject.from_claims(Subjects.opaque("abc"))

    assert_equal "abc", subject.opaque_id
    refute_predicate subject, :has_user?
    assert_nil subject.sub
    assert_nil subject.session_id
    refute_empty subject
  end

  def test_resolves_complex_subject_with_user_and_session
    subject = Subject.from_claims(
      user_and_session(Subjects.iss_sub("https://idp.example", "alice"), Subjects.opaque("session-1"))
    )

    assert_predicate subject, :complex?
    assert_equal "https://idp.example", subject.issuer
    assert_equal "alice", subject.sub
    assert_equal "session-1", subject.session_id
    refute_nil subject.session
    assert_equal Format::OPAQUE, subject.session.format
    assert_equal %w[session user], subject.member_names
  end

  def test_keycloak_all_sessions_marker_names_only_the_user
    subject = Subject.from_claims(
      user_and_session(Subjects.iss_sub("https://idp.example", "alice"), Subjects.opaque(EasySsf::ALL_SESSIONS))
    )

    assert_equal "alice", subject.sub
    assert_nil subject.session_id
    assert_nil subject.session
    # the raw claim keeps the member
    assert_equal %w[session user], subject.member_names
    # without a user the marker is an ordinary session identifier
    only_session = Subject.from_claims(user_and_session(nil, Subjects.opaque(EasySsf::ALL_SESSIONS)))

    assert_equal EasySsf::ALL_SESSIONS, only_session.session_id
  end

  def test_resolves_complex_subject_with_opaque_user
    subject = Subject.from_claims(user_and_session(Subjects.opaque("user-1"), Subjects.opaque("session-1")))

    assert_equal "user-1", subject.sub
    assert_nil subject.issuer
    assert_nil subject.opaque_id
    assert_predicate subject, :has_user?
  end

  def test_resolves_complex_subject_without_format_of_early_drafts
    subject = Subject.from_claims(
      {
        "user" => { "format" => "iss_sub", "iss" => "https://idp.example", "sub" => "alice" },
        "session" => { "format" => "opaque", "id" => "s1" }
      }
    )

    assert_predicate subject, :complex?
    assert_equal "alice", subject.sub
    assert_equal "s1", subject.session_id
  end

  def test_other_formats_of_rfc_9493_name_the_user
    [
      [Subjects.account("acct:alice@example.com"), "acct:alice@example.com"],
      [Subjects.phone_number("+12025550123"), "+12025550123"],
      [Subjects.did("did:example:123"), "did:example:123"],
      [Subjects.uri("https://example.com/alice"), "https://example.com/alice"]
    ].each do |identifier, value|
      subject = Subject.from_claims(identifier)

      assert_predicate subject, :has_user?, identifier.inspect
      refute_nil subject.user_identifier
      assert_equal value, subject.user_identifier.value
      assert_nil subject.sub
    end
  end

  def test_scim_resource_of_rfc_9967_names_the_user_by_its_uri
    user = Subject.from_claims(Subjects.scim("/Users/2b2f880a", external_id: "ext-1")).user_identifier

    refute_nil user
    assert_predicate user, :scim?
    assert_equal "/Users/2b2f880a", user.value
    assert_equal "ext-1", user.claim("externalId")
    refute Subjects.scim("/Users/1").key?("externalId")
  end

  def test_aliases_carry_every_identifier
    user = Subject.from_claims(
      Subjects.aliases(Subjects.iss_sub("https://idp.example", "alice"), Subjects.email("alice@example.com"))
    ).user_identifier

    refute_nil user
    assert_nil user.value, "an aliases identifier has no value of its own"
    found = user.aliases

    assert_equal 2, found.length
    assert_equal "alice", found[0].value
    assert_equal "alice@example.com", found[1].value
    other = SubjectIdentifier.from_claims(Subjects.iss_sub("i", "s"))

    refute_nil other
    assert_empty other.aliases
  end

  def test_unknown_format_is_kept_without_value
    user = Subject.from_claims({ "format" => "custom", "thing" => "x" }).user_identifier

    refute_nil user
    assert_equal "custom", user.format
    assert_nil user.value
    assert_equal "x", user.claim("thing")
  end

  def test_identifier_without_format_is_empty
    assert_empty Subject.from_claims({ "sub" => "alice" })
    assert_nil SubjectIdentifier.from_claims({})
    assert_nil SubjectIdentifier.from_claims({ "format" => " " })
    assert_nil SubjectIdentifier.from_claims(nil)
  end

  def test_complex_subject_exposes_all_members
    subject = Subject.from_claims(
      Subjects.complex_members(
        {
          "user" => Subjects.iss_sub("https://idp.example", "alice"),
          "device" => Subjects.opaque("dev-1"),
          "tenant" => Subjects.opaque("t-1"),
          "application" => Subjects.opaque("app-1"),
          "org_unit" => Subjects.opaque("ou-1"),
          "group" => Subjects.opaque("g-1")
        }
      )
    )

    assert_equal "dev-1", subject.device.value
    assert_equal "t-1", subject.tenant.value
    assert_equal "app-1", subject.application.value
    assert_equal "ou-1", subject.org_unit.value
    assert_equal "g-1", subject.group.value
    assert_equal subject.device, subject.member("device")
    assert_equal 6, subject.members.length
    assert_equal 7, EasySsf::MEMBERS.length
  end

  def test_without_session_widens_to_user
    subject = Subject.from_claims(
      user_and_session(Subjects.iss_sub("https://idp.example", "alice"), Subjects.opaque("session-1"))
    )
    widened = subject.without_session

    assert_equal "alice", widened.sub
    assert_nil widened.session_id
    assert_equal subject.raw, widened.raw
    simple = Subject.from_claims(Subjects.email("a@b"))

    assert_same simple, simple.without_session
  end

  def test_subjects_compare_by_their_claims
    a = Subject.from_claims(user_and_session(Subjects.iss_sub("i", "alice"), Subjects.opaque("s")))
    b = Subject.from_claims(user_and_session(Subjects.iss_sub("i", "alice"), Subjects.opaque("s")))

    assert_equal a, b
    assert_equal a.hash, b.hash
    assert a.eql?(b)
    refute_equal a, a.without_session
  end

  def test_event_token_reads_the_profile_claims
    claims = Claims.parse(<<~JSON)
      {
        "jti": "1", "iss": "https://t.example", "iat": 1700000000, "aud": ["a", "b"],
        "txn": "tx-1", "sub_id": { "format": "opaque", "id": "x" },
        "events": { "https://e.example/one": {} }
      }
    JSON
    token = EasySsf::EventToken.from_claims(claims)

    refute_nil token
    assert_equal "1", token.jti
    assert_equal "https://t.example", token.issuer
    assert_equal Time.at(1_700_000_000).utc, token.issued_at
    assert_equal %w[a b], token.audience
    assert_equal "tx-1", token.txn
    assert_equal "x", token.subject_id["id"]
    assert_equal "https://t.example::1", token.idempotency_key
    assert_equal 7, token.claims.length

    single = EasySsf::EventToken.from_claims(
      { "jti" => "1", "iss" => "i", "iat" => 1.0, "aud" => "one", "events" => { "e" => {} } }
    )

    refute_nil single
    assert_equal ["one"], single.audience
    assert_nil single.txn
    assert_nil single.subject_id

    [
      '{ "iss": "i", "iat": 1, "events": { "e": {} } }',
      '{ "jti": "", "iss": "i", "iat": 1, "events": { "e": {} } }',
      '{ "jti": "1", "iat": 1, "events": { "e": {} } }',
      '{ "jti": "1", "iss": "i", "events": { "e": {} } }',
      '{ "jti": "1", "iss": "i", "iat": "now", "events": { "e": {} } }',
      '{ "jti": "1", "iss": "i", "iat": true, "events": { "e": {} } }',
      '{ "jti": "1", "iss": "i", "iat": 1, "events": {} }',
      '{ "jti": "1", "iss": "i", "iat": 1 }'
    ].each do |broken|
      assert_nil EasySsf::EventToken.from_claims(Claims.parse(broken)), broken
    end
  end

  def test_event_timestamp_in_seconds_or_milliseconds
    assert_equal Time.at(1_700_000_000).utc, Claims.event_timestamp(1_700_000_000.0)
    assert_equal Time.at(1_700_000_000).utc, Claims.event_timestamp(1_700_000_000_123)
    assert_nil Claims.event_timestamp("2024-01-01")
    assert_nil Claims.event_timestamp(nil)
    assert_nil Claims.event_timestamp(true)
    assert_nil Claims.event_timestamp(Float::NAN)
  end

  # Ruby only: frozen is not deeply frozen, and JSON.parse returns Strings a handler could change.
  def test_token_cannot_be_changed_at_any_depth
    claims = JSON.parse(<<~JSON)
      {"jti": "1", "iss": "https://t.example", "iat": 1, "aud": ["a", "b"], "txn": "t-1",
       "sub_id": {"format": "opaque", "id": "s1"},
       "events": {"https://e.example/type": {"reasons": ["one", {"deep": "two"}]}}}
    JSON
    token = EasySsf::EventToken.from_claims(claims)

    [
      -> { token.jti.upcase! }, -> { token.issuer << "/x" }, -> { token.txn.clear },
      -> { token.audience << "c" }, -> { token.audience.first.upcase! },
      -> { token.subject_id["id"] = "s2" }, -> { token.subject_id["id"].upcase! },
      -> { token.events.clear }, -> { token.events["https://e.example/type"]["reasons"] << "three" },
      -> { token.events["https://e.example/type"]["reasons"][1]["deep"].upcase! },
      -> { token.claims["jti"] = "2" }, -> { token.claims["events"].keys.first << "x" },
      -> { token.idempotency_key << "x" }, -> { token.identity << "x" }
    ].each_with_index do |change, index|
      assert_raises(FrozenError, "change #{index}") { change.call }
    end
    assert_equal "https://t.example::1", token.idempotency_key
    assert_equal ["https://t.example", "1"], token.identity
    assert_same token.claims["events"], token.events, "the members are those of the claims, not copied twice"
    assert_same token.claims["sub_id"], token.subject_id
    # what is frozen already is not copied
    frozen = EasySsf::Internal.frozen_copy(claims)

    assert_same frozen, EasySsf::Internal.frozen_copy(frozen)
    assert_same frozen, EasySsf::EventToken.from_claims(frozen).claims
    # the claims the token was built from are the caller's: left as they were, and no longer shared
    refute_predicate claims, :frozen?
    claims["jti"].upcase!
    claims["events"].clear

    assert_equal "1", token.jti
    assert_equal ["https://e.example/type"], token.events.keys
  end

  # What is given beside the claims is kept as given: 1.0 is not the 1 of the claims, though
  # 1 == 1.0, so the member of the claims does not stand in for it.
  def test_events_given_beside_the_claims_keep_the_type_of_their_numbers
    claims = { "jti" => "1", "iss" => "https://t.example", "iat" => 1,
               "events" => { "e" => { "n" => 1, "list" => [2] } }, "sub_id" => { "n" => 3 } }
    token = EasySsf::EventToken.new(
      jti: "1", iss: "https://t.example", iat: 1, claims: claims,
      events: { "e" => { "n" => 1.0, "list" => [2.0] } }, subject_id: { "n" => 3.0 }
    )

    assert_instance_of Float, token.events["e"]["n"]
    assert_instance_of Float, token.events["e"]["list"].first
    assert_instance_of Float, token.subject_id["n"]
    assert_instance_of Integer, token.claims["events"]["e"]["n"]
    assert_predicate token.events["e"]["list"], :frozen?
  end

  # The joined text of the other ports is not a pair; the pair is.
  def test_identity_tells_sets_apart_that_share_an_idempotency_key
    one = EasySsf::EventToken.from_claims(
      { "jti" => "b::c", "iss" => "https://t.example/a", "iat" => 1, "events" => { "e" => {} } }
    )
    other = EasySsf::EventToken.from_claims(
      { "jti" => "c", "iss" => "https://t.example/a::b", "iat" => 1, "events" => { "e" => {} } }
    )

    assert_equal one.idempotency_key, other.idempotency_key
    refute_equal one.identity, other.identity
  end
end
