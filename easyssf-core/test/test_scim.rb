# frozen_string_literal: true

require "test_helper"
require "easyssf/core"

class ScimTest < Minitest::Test
  Scim = EasySsf::Scim
  Event = EasySsf::Scim::Event
  Operation = EasySsf::Scim::Operation
  ScimSubject = EasySsf::Scim::ScimSubject
  EventTypes = EasySsf::EventTypes
  Subject = EasySsf::Subject
  Subjects = EasySsf::Subjects

  def token(sub_id, events)
    claims = { "jti" => "1", "iss" => "https://t.example", "iat" => 1_700_000_000, "events" => events }
    claims["sub_id"] = sub_id unless sub_id.nil?
    event_token = EasySsf::EventToken.from_claims(claims)

    refute_nil event_token
    event_token
  end

  def scim_subject(uri)
    subject = ScimSubject.of(Subject.from_claims(Subjects.scim(uri)))

    refute_nil subject
    subject
  end

  def test_every_scim_event_type_has_an_operation_and_an_alias
    Scim::KNOWN.each do |operation, event_type|
      assert_same operation, Operation.of(event_type)
      event_alias = EventTypes.alias_of(event_type)

      refute_equal event_type, event_alias, "#{event_type} has no alias"
      assert Scim.scim_event?(event_alias)
      assert_includes operation.event_types, event_type
      assert_equal operation.value, operation.to_s
    end
    assert_equal 2, Operation::CREATE.event_types.length
    assert_equal 1, Operation::DELETE.event_types.length
    assert_empty Operation::UNKNOWN.event_types
    assert_same Operation::UNKNOWN, Operation.of("CaepSessionRevoked")
    refute Scim.scim_event?("CaepSessionRevoked")
    refute Scim.scim_event?("urn:ietf:params:scim:event:future")
    assert_predicate Operation::CREATE, :provisioning?
    assert_predicate Operation::DEACTIVATE, :provisioning?
    refute_predicate Operation::FEED_ADD, :provisioning?
    refute_predicate Operation::FEED_REMOVE, :provisioning?
    refute_predicate Operation::ASYNC_RESPONSE, :provisioning?
    refute_predicate Operation::UNKNOWN, :provisioning?
    assert_equal "Unknown", Operation::UNKNOWN.to_s
  end

  # nil where Python has "" for an absent member
  def test_full_and_notice_events
    full = Event.of(
      "ScimProvCreateFull", scim_subject("/Users/1"), { "data" => { "userName" => "alice" }, "version" => 'W/"1"' }
    )

    refute_nil full
    assert_predicate full, :full?
    refute_predicate full, :notice?
    assert_equal({ "userName" => "alice" }, full.data)
    assert_equal 'W/"1"', full.version
    assert_empty full.attributes
    assert_same Operation::CREATE, full.operation
    assert_equal "1", full.subject.id
    notice = Event.of("ScimProvPatchNotice", nil, { "attributes" => ["emails", "name.familyName", 3] })

    refute_nil notice
    assert_predicate notice, :notice?
    assert_equal ["emails", "name.familyName"], notice.attributes
    assert_nil notice.data
    delete = Event.of("ScimProvDelete", nil, nil)

    refute_nil delete
    refute_predicate delete, :full?
    refute_predicate delete, :notice?
    assert_empty delete.payload
    assert_nil delete.version
    assert_nil delete.subject
    async_response = Event.of(
      "ScimMiscAsyncResponse",
      nil,
      {
        "method" => "POST", "status" => "409",
        "response" => { "scimType" => "uniqueness", "detail" => "exists" }
      }
    )

    refute_nil async_response
    assert_equal "POST", async_response.method
    assert_equal "POST", async_response.http_method
    # with a name it is Object#method still
    assert_equal "409", async_response.method(:status).call
    assert_equal "409", async_response.status
    assert_equal({ "scimType" => "uniqueness", "detail" => "exists" }, async_response.response)
    assert_nil delete.method
    assert_nil delete.status
    assert_nil delete.response
  end

  def test_finds_all_scim_events_of_a_set_in_order_and_ignores_others
    events = Event.in_token(
      token(
        Subjects.scim("/Users/42"),
        {
          EventTypes::SCIM_PROV_CREATE_FULL => { "data" => {} },
          EventTypes::CAEP_SESSION_REVOKED => {},
          EventTypes::SCIM_FEED_ADD => {}
        }
      )
    )

    assert_equal [Operation::FEED_ADD, Operation::CREATE], events.map(&:operation)
    assert_equal "/Users/42", events[1].subject.uri
    assert_same events[1].subject, events[0].subject
    # the subject is nil unless the SET has a scim subject
    iss_sub = Subjects.iss_sub("https://idp.example", "alice")

    assert_nil Event.in_token(token(iss_sub, { EventTypes::SCIM_PROV_DELETE => {} }))[0].subject
    assert_nil Event.in_token(token(nil, { EventTypes::SCIM_PROV_DELETE => {} }))[0].subject
    activate = Event.of("ScimProvActivate", nil, nil)

    assert_equal EventTypes::SCIM_PROV_ACTIVATE, activate.event_type
    assert_nil Event.of("CaepSessionRevoked", nil, nil)
  end

  # nil where Python has "" for an absent member
  def test_subject
    subject = scim_subject("/Users/2b2f880a")

    assert_equal "Users", subject.resource_type
    assert_equal "2b2f880a", subject.id
    assert_nil subject.external_id
    assert_equal "/Users/2b2f880a", subject.uri
    subject = scim_subject("https://scim.example/v2/Groups/g1?attributes=members")

    assert_equal "Groups", subject.resource_type
    assert_equal "g1", subject.id
    from_id = ScimSubject.of(
      Subject.from_claims(
        { "format" => "scim", "uri" => "/Users/from-uri", "id" => "from-id", "externalId" => "ext" }
      )
    )

    refute_nil from_id
    assert_equal "from-id", from_id.id
    assert_equal "ext", from_id.external_id
    with_attributes = ScimSubject.of(
      Subject.from_claims({ "format" => "scim", "uri" => "/Users/1", "userName" => "alice", "active" => true })
    )

    refute_nil with_attributes
    assert_equal "alice", with_attributes.attribute("userName")
    assert_nil with_attributes.attribute("active")
    assert_same true, with_attributes.claims["active"]
    assert_equal "scim", with_attributes.identifier.format
    no_uri = ScimSubject.of(Subject.from_claims({ "format" => "scim", "externalId" => "ext" }))

    refute_nil no_uri
    assert_nil no_uri.uri
    assert_nil no_uri.resource_type
    assert_nil no_uri.id
    assert_nil ScimSubject.of(Subject.from_claims(Subjects.email("a@b.example")))
    assert_nil ScimSubject.of(Subject.empty)
    assert_nil ScimSubject.of(nil)
    assert_nil ScimSubject.from_identifier(nil)
    complex_user = ScimSubject.of(
      Subject.from_claims(Subjects.complex_subject(user: Subjects.scim("/Users/7"), session: Subjects.opaque("s1")))
    )

    assert_equal "7", complex_user.id
    assert_equal scim_subject("/Users/1"), scim_subject("/Users/1")
    refute_equal scim_subject("/Users/1"), scim_subject("/Users/2")
  end
end
