# frozen_string_literal: true

module EasySsf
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
end
