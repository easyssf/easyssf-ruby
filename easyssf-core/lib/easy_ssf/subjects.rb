# frozen_string_literal: true

module EasySsf
  # Constructors for subject identifiers (RFC 9493) as they appear in the +sub_id+ claim of a SET
  # and in requests to add or remove subjects of a stream; the +SsfSubjectIdentifiers+ of the Java
  # library. They return the JSON object (a Hash with String keys), so they can be nested,
  # serialized and resolved.
  module Subjects
    module_function

    # A subject identified by its issuer and its identifier at that issuer.
    def iss_sub(issuer, sub)
      { "format" => Format::ISS_SUB, "iss" => issuer, "sub" => sub }
    end

    # A subject identified by an email address.
    def email(address)
      { "format" => Format::EMAIL, "email" => address }
    end

    # A subject identified by an opaque identifier.
    def opaque(identifier)
      { "format" => Format::OPAQUE, "id" => identifier }
    end

    # A subject identified by an <tt>acct:</tt> URI (RFC 7565).
    def account(acct_uri)
      { "format" => Format::ACCOUNT, "uri" => acct_uri }
    end

    # A subject identified by a telephone number in E.164 format.
    def phone_number(number)
      { "format" => Format::PHONE_NUMBER, "phone_number" => number }
    end

    # A subject identified by a decentralized identifier.
    def did(url)
      { "format" => Format::DID, "url" => url }
    end

    # A subject identified by a URI.
    def uri(value)
      { "format" => Format::URI, "uri" => value }
    end

    # A SCIM resource (RFC 9967), the subject of SCIM Events.
    #
    # +resource_uri+ is the relative path of the resource, for example <tt>/Users/2b2f880a</tt>;
    # +external_id+ is added as +externalId+ when given.
    def scim(resource_uri, external_id: nil)
      identifier = { "format" => Format::SCIM, "uri" => resource_uri }
      identifier["externalId"] = external_id unless Claims.blank?(external_id)
      identifier
    end

    # A subject with several identifiers that all name it.
    def aliases(*identifiers)
      { "format" => Format::ALIASES, "identifiers" => identifiers }
    end

    # A complex subject with the given members (user, session, device, tenant, ...), each a
    # subject identifier. The names may be Strings or Symbols.
    def complex_members(members)
      identifier = { "format" => Format::COMPLEX }
      members.each { |name, member| identifier[name.to_s] = member }
      identifier
    end

    # A subject made up of a user and a session, either may be +nil+.
    def complex_subject(user: nil, session: nil)
      members = {}
      members[Member::USER] = user unless user.nil?
      members[Member::SESSION] = session unless session.nil?
      complex_members(members)
    end
  end
end
