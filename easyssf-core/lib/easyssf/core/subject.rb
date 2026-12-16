# frozen_string_literal: true

module EasySsf
  # Subject identifier formats of RFC 9493 and the +scim+ format of SCIM Events (RFC 9967).
  #
  # An open set: any format is represented by SubjectIdentifier, these are known by name.
  module Format
    # An <tt>acct:</tt> URI (RFC 7565).
    ACCOUNT = "account"
    # An email address.
    EMAIL = "email"
    # An issuer and the subject at that issuer.
    ISS_SUB = "iss_sub"
    # An identifier that does not tell what it names.
    OPAQUE = "opaque"
    # E.164.
    PHONE_NUMBER = "phone_number"
    # A decentralized identifier.
    DID = "did"
    # A URI.
    URI = "uri"
    # Several identifiers that name the same subject.
    ALIASES = "aliases"
    # A SCIM resource named by its relative uri, with its externalId and id if known (RFC 9967, 2.1).
    SCIM = "scim"
    # Marks a complex subject (SSF 1.0, section 5).
    COMPLEX = "complex"
  end

  # The members of a complex subject (SSF 1.0, section 5).
  module Member
    USER = "user"
    SESSION = "session"
    DEVICE = "device"
    APPLICATION = "application"
    TENANT = "tenant"
    ORG_UNIT = "org_unit"
    GROUP = "group"
  end

  # The members of a complex subject Subject gives access to, in the order of SSF 1.0.
  MEMBERS = [
    Member::USER, Member::SESSION, Member::DEVICE, Member::APPLICATION, Member::TENANT, Member::ORG_UNIT,
    Member::GROUP
  ].freeze

  # The session identifier Keycloak uses to refer to all sessions of a user.
  ALL_SESSIONS = "ALL"

  # A subject identifier (RFC 9493): a format and the members that format defines.
  #
  # Any format is represented, the ones of RFC 9493 and the +scim+ format are known by name.
  class SubjectIdentifier
    VALUE_MEMBER = {
      Format::ISS_SUB => "sub",
      Format::EMAIL => "email",
      Format::OPAQUE => "id",
      Format::ACCOUNT => "uri",
      Format::URI => "uri",
      Format::SCIM => "uri",
      Format::PHONE_NUMBER => "phone_number",
      Format::DID => "url"
    }.freeze
    private_constant :VALUE_MEMBER

    # The format, never blank.
    attr_reader :format
    # The members of the identifier as received, including +format+.
    attr_reader :claims

    # Reads an identifier. Lenient: +nil+ if it is not an object with a non-blank string +format+.
    def self.from_claims(identifier)
      format = Claims.string_member(identifier, "format")
      format.nil? ? nil : new(format, identifier)
    end

    def initialize(format, claims)
      @format = format
      @claims = claims
    end

    # Whether the identifier has the given format.
    def format?(format)
      @format == format
    end

    # Whether the format is +iss_sub+.
    def iss_sub?
      format?(Format::ISS_SUB)
    end

    # Whether the format is +email+.
    def email?
      format?(Format::EMAIL)
    end

    # Whether the format is +opaque+.
    def opaque?
      format?(Format::OPAQUE)
    end

    # Whether the format is +scim+.
    def scim?
      format?(Format::SCIM)
    end

    # A member of the identifier, +nil+ if absent or not a non-blank string.
    def claim(name)
      Claims.string_member(@claims, name)
    end

    # The issuer of an +iss_sub+ identifier, +nil+ for other formats.
    def issuer
      iss_sub? ? claim("iss") : nil
    end

    # The member that identifies the subject within its format.
    #
    # +sub+ of +iss_sub+, +email+, +id+ of +opaque+, +uri+ of +account+, +uri+ and +scim+,
    # +phone_number+, +url+ of +did+. +nil+ for +aliases+ and unknown formats.
    def value
      member = VALUE_MEMBER[@format]
      member.nil? ? nil : claim(member)
    end

    # The identifiers of an +aliases+ identifier, empty for other formats.
    def aliases
      return [] unless format?(Format::ALIASES)

      identifiers = @claims["identifiers"]
      return [] unless identifiers.is_a?(Array)

      identifiers.filter_map { |element| SubjectIdentifier.from_claims(element) }
    end

    def ==(other)
      other.is_a?(SubjectIdentifier) && other.format == @format && other.claims == @claims
    end
    alias eql? ==

    def hash
      [@format, @claims].hash
    end

    def inspect
      "#<#{self.class.name} #{@claims.inspect}>"
    end
  end

  # The subject of a SET (its +sub_id+ claim): a simple subject identifier (RFC 9493), or a
  # complex subject whose members (user, session, device, tenant, ...) are identifiers.
  #
  # #user_identifier and #session are the two members the receiver acts on, and #issuer, #sub,
  # #session_id, #email and #opaque_id are shortcuts to their most common values. Everything else
  # is available through #member and #raw.
  #
  # Keycloak reports the revocation of all sessions of a user with a session member whose
  # identifier is ALL_SESSIONS. Such a subject is resolved like one that names only the user: it
  # has no session.
  #
  # Subject.empty is the subject of a SET that carried none.
  class Subject
    # The subject identifier as received, +nil+ if the SET carried none.
    attr_reader :raw
    # The identifier of a simple subject, +nil+ for a complex subject or none.
    attr_reader :identifier

    class << self
      # The subject of a SET that carried none.
      def empty
        new
      end

      # Resolves the given +sub_id+ claim; lenient, empty for +nil+, an empty object or anything
      # that is not an object.
      def from_claims(subject_id)
        return empty if !subject_id.is_a?(Hash) || subject_id.empty?

        format = subject_id["format"]
        # Early SSF drafts used complex subjects without a format member
        complex = format == Format::COMPLEX || (!format.is_a?(String) && subject_id.each_value.any?(Hash))
        return new(subject_id, SubjectIdentifier.from_claims(subject_id)) unless complex

        members = subject_id.keys.grep(String).sort.filter_map do |name|
          identifier = SubjectIdentifier.from_claims(Claims.object_member(subject_id, name))
          [name, identifier] unless identifier.nil?
        end
        subject = new(subject_id, nil, members)
        session = subject.session
        if !session.nil? && !subject.user.nil? && session.opaque? && session.value == ALL_SESSIONS
          subject = subject.without_session
        end
        subject
      end
    end

    def initialize(raw = nil, identifier = nil, members = [])
      @raw = raw
      @identifier = identifier
      @members = members.map(&:freeze).freeze
    end

    # The members of a complex subject as pairs of name and SubjectIdentifier, by name in
    # alphabetical order; a simple subject has none.
    attr_reader :members

    # The names of the members of a complex subject, whether or not #member can read them; empty
    # for a simple subject.
    def member_names
      return [] if !@identifier.nil? || @raw.nil?

      @raw.keys.grep(String).sort.select { |name| name != "format" && @raw[name].is_a?(Hash) }
    end

    # Whether this is a complex subject.
    def complex?
      !@members.empty?
    end

    # The member of a complex subject with the given name, +nil+ if absent.
    def member(name)
      @members.each { |member_name, identifier| return identifier if member_name == name }
      nil
    end

    # The +user+ member of a complex subject.
    def user
      member(Member::USER)
    end

    # The +session+ member of a complex subject.
    def session
      member(Member::SESSION)
    end

    # The +device+ member of a complex subject.
    def device
      member(Member::DEVICE)
    end

    # The +application+ member of a complex subject.
    def application
      member(Member::APPLICATION)
    end

    # The +tenant+ member of a complex subject.
    def tenant
      member(Member::TENANT)
    end

    # The +org_unit+ member of a complex subject.
    def org_unit
      member(Member::ORG_UNIT)
    end

    # The +group+ member of a complex subject.
    def group
      member(Member::GROUP)
    end

    # The identifier that names the user: the user member of a complex subject, or the identifier
    # of a simple subject unless it is opaque, which may as well name a session (see #opaque_id).
    # +nil+ if the subject does not name a user.
    def user_identifier
      return user if @identifier.nil?

      @identifier.opaque? ? nil : @identifier
    end

    # The issuer of the user, from an +iss_sub+ identifier; +nil+ otherwise.
    def issuer
      user_identifier&.issuer
    end

    # The identifier of the user at the issuer: +sub+ of an +iss_sub+ identifier, or the +id+ of
    # an opaque user of a complex subject; +nil+ otherwise.
    def sub
      user = user_identifier
      return nil if user.nil? || !(user.iss_sub? || user.opaque?)

      user.value
    end

    # The identifier of the session, +nil+ if the subject names none.
    def session_id
      session&.value
    end

    # The email address of the user, from an +email+ identifier; +nil+ otherwise.
    def email
      user = user_identifier
      !user.nil? && user.email? ? user.value : nil
    end

    # The identifier of a simple opaque subject, which does not tell whether it names a user or a
    # session; +nil+ otherwise.
    def opaque_id
      !@identifier.nil? && @identifier.opaque? ? @identifier.value : nil
    end

    # Whether the SET carried no subject identifier that could be resolved.
    def empty?
      @identifier.nil? && @members.empty?
    end

    # Whether this subject identifies a user (as opposed to only a session).
    def has_user?
      !user_identifier.nil?
    end

    # This subject without its session, i.e. widened to the user.
    def without_session
      return self if session.nil?

      Subject.new(@raw, @identifier, @members.reject { |name, _| name == Member::SESSION })
    end

    def ==(other)
      other.is_a?(Subject) && other.raw == @raw && other.members == @members
    end
    alias eql? ==

    def hash
      [@raw, @members].hash
    end

    def inspect
      "#<#{self.class.name} #{@raw.inspect}>"
    end
  end
end
