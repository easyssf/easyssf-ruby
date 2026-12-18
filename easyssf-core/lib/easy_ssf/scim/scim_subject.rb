# frozen_string_literal: true

module EasySsf
  module Scim
    # The subject of a SCIM Event (RFC 9967, section 2.1): a SCIM resource named by a +scim+
    # subject identifier. The identifier carries the relative +uri+ of the resource (its resource
    # type endpoint plus its id, for example <tt>/Users/2b2f880af6674ac284bae9381673d462</tt>),
    # the +externalId+ and +id+ of the resource if known, and possibly further attributes of the
    # resource that are unique at the SCIM service provider, such as +userName+.
    #
    # Named +ScimSubject+ so that it does not clash with EasySsf::Subject, the subject of a SET.
    class ScimSubject
      # The +scim+ subject identifier as received.
      attr_reader :identifier

      class << self
        # The SCIM subject of an identifier, +nil+ if the identifier is +nil+ or not of format
        # +scim+.
        def from_identifier(identifier)
          identifier.nil? || !identifier.scim? ? nil : new(identifier)
        end

        # The SCIM subject of a SET's subject, +nil+ if the subject is not a +scim+ identifier
        # (nor a complex subject whose user is one).
        def of(subject)
          subject.nil? ? nil : from_identifier(subject.user_identifier)
        end
      end

      def initialize(identifier)
        @identifier = identifier
      end

      # The relative path of the resource at the SCIM service provider, which RFC 9967 requires;
      # +nil+ if the transmitter left it out nevertheless.
      def uri
        @identifier.claim("uri")
      end

      # The resource type endpoint of the #uri, for example +Users+ or +Groups+; +nil+ if the uri
      # has no such segment.
      def resource_type
        parts = segments
        parts.length < 2 ? nil : parts[-2]
      end

      # The id of the resource: the +id+ attribute of the identifier or, if absent, the last
      # segment of the #uri; +nil+ if there is neither.
      def id
        @identifier.claim("id") || segments.last
      end

      # The +externalId+ of the resource, the identifier the receiver's domain knows it by; +nil+
      # if absent.
      def external_id
        @identifier.claim("externalId")
      end

      # A further attribute of the identifier, such as +userName+; +nil+ if absent or not a
      # non-blank string.
      def attribute(name)
        @identifier.claim(name)
      end

      # All members of the identifier as received, including +format+.
      def claims
        @identifier.claims
      end

      def ==(other)
        other.is_a?(ScimSubject) && other.identifier == @identifier
      end
      alias eql? ==

      def hash
        @identifier.hash
      end

      def inspect
        "#<#{self.class.name} #{@identifier.claims.inspect}>"
      end

      private

      def segments
        path = uri
        return [] if path.nil?

        path.split("?", 2).first.to_s.split("/").reject(&:empty?)
      end
    end
  end
end
