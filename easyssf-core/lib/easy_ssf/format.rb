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
end
