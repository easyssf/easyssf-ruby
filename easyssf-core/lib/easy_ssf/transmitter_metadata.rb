# frozen_string_literal: true

module EasySsf
  # The +spec_version+ of the final SSF 1.0 specification; SpecVersion::SSF_1_0 as text.
  SPEC_VERSION_1_0 = "1_0"

  # The transmitter configuration metadata published at <tt>.well-known/ssf-configuration</tt>
  # (SSF 1.0, section 7.1): the issuer of the transmitter, the location of its JWK Set if any, and
  # all members of the metadata document.
  class TransmitterMetadata
    # The transmitter issuer.
    attr_reader :issuer
    # The location of the transmitter's JWK Set, +nil+ if the metadata has none.
    attr_reader :jwks_uri
    # All members of the metadata document.
    attr_reader :claims

    ENDPOINTS = %i[
      configuration_endpoint status_endpoint add_subject_endpoint remove_subject_endpoint verification_endpoint
    ].freeze
    private_constant :ENDPOINTS

    class << self
      # Writes the metadata of a transmitter: an argument for each member of SSF 1.0, section
      # 7.1, in the order of the specification, and +claims+ for any other. A member that is
      # <tt>""</tt> or +nil+ is left out; +authorization_schemes+ are the +spec_urn+ of each
      # scheme, +delivery_methods_supported+ are DeliveryMethod values or their names, and
      # +spec_version+ is a SpecVersion, +nil+ to leave it out. The builder of
      # +SsfTransmitterMetadata+ of the Java library.
      #
      # Raises ArgumentError if the issuer or the name of a claim is empty.
      def of(issuer, spec_version: SpecVersion::SSF_1_0, jwks_uri: nil, delivery_methods_supported: nil,
             critical_subject_members: nil, authorization_schemes: nil, default_subjects: nil, claims: nil,
             **endpoints)
        raise ArgumentError, "the issuer must not be empty" if Claims.blank?(issuer)
        raise ArgumentError, "unknown keyword(s): #{(endpoints.keys - ENDPOINTS).join(", ")}" unless
          (endpoints.keys - ENDPOINTS).empty?

        members = {}
        members["spec_version"] = SpecVersion.of(spec_version).value unless spec_version.nil?
        members["issuer"] = issuer
        written = {
          "jwks_uri" => jwks_uri,
          "delivery_methods_supported" => delivery_methods_supported&.map { |method| DeliveryMethod.of(method).uri },
          **ENDPOINTS.to_h { |name| [name.to_s, endpoints[name]] },
          "critical_subject_members" => critical_subject_members&.to_a&.dup,
          "authorization_schemes" => authorization_schemes&.map { |urn| { "spec_urn" => urn } },
          "default_subjects" => default_subjects
        }
        written.each { |name, value| members[name] = value unless value.nil? || value == "" }
        (claims || {}).each do |name, value|
          raise ArgumentError, "the name of a claim must not be empty" if Claims.blank?(name.to_s)

          members[name.to_s] = value unless value.nil?
        end
        new(issuer, jwks_uri, members)
      end

      # Reads the metadata a transmitter published (SSF 1.0, section 7.1).
      #
      # Raises ArgumentError if the +issuer+ is no String, without which the document is not the
      # metadata of anybody.
      def parse(claims)
        issuer = claims.is_a?(Hash) ? claims["issuer"] : nil
        raise ArgumentError, "issuer must be a string" unless issuer.is_a?(String) && !Claims.blank?(issuer)

        new(issuer, Claims.string_member(claims, "jwks_uri"), claims.dup)
      end

      # Reads the metadata a transmitter published, leniently: +nil+ where parse refuses, and
      # for no claims.
      def from_claims(claims)
        claims.nil? ? nil : parse(claims)
      rescue ArgumentError
        nil
      end
    end

    # +issuer+ is the issuer of the transmitter, +jwks_uri+ the location of its JWK Set, +nil+
    # for none, +claims+ all members of the metadata document.
    def initialize(issuer, jwks_uri, claims = nil)
      @issuer = issuer
      @jwks_uri = Claims.blank?(jwks_uri) ? nil : jwks_uri
      @claims = claims || {}
    end

    # The +spec_version+ as one of the versions easyssf knows, a SpecVersion: the first
    # implementer's draft if the transmitter names none (SSF 1.0, section 7.1), +nil+ for a
    # version easyssf does not know.
    def version
      SpecVersion.named(spec_version)
    end

    # The version of the specification the transmitter implements (+spec_version+), +nil+ if the
    # transmitter does not say.
    def spec_version
      Claims.string_member(@claims, "spec_version")
    end

    # The delivery method URIs the transmitter supports (+delivery_methods_supported+), empty if
    # the transmitter does not say.
    def delivery_methods_supported
      Claims.strings(@claims["delivery_methods_supported"])
    end

    # Whether the transmitter supports the delivery method; +true+ as well if it does not say
    # which methods it supports.
    def supports_delivery_method?(method)
      supported = delivery_methods_supported
      supported.empty? || supported.include?(DeliveryMethod.of(method).uri)
    end

    # The members of a complex subject the transmitter requires to be understood
    # (+critical_subject_members+), empty if none.
    def critical_subject_members
      Claims.strings(@claims["critical_subject_members"])
    end

    # The authorization schemes of the management endpoints (+authorization_schemes+), each with a
    # +spec_urn+, empty if the transmitter does not say.
    def authorization_schemes
      array = @claims["authorization_schemes"]
      array.is_a?(Array) ? array.grep(Hash) : []
    end

    # Which subjects a stream receives events for by default (+default_subjects+): +ALL+ or
    # +NONE+, +nil+ if the transmitter does not say.
    def default_subjects
      Claims.string_member(@claims, "default_subjects")
    end

    # The endpoint to create, read, update and delete streams, +nil+ if absent.
    def configuration_endpoint
      Claims.string_member(@claims, "configuration_endpoint")
    end

    # The endpoint to read and update the status of a stream, +nil+ if absent.
    def status_endpoint
      Claims.string_member(@claims, "status_endpoint")
    end

    # The endpoint to add subjects to a stream, +nil+ if absent.
    def add_subject_endpoint
      Claims.string_member(@claims, "add_subject_endpoint")
    end

    # The endpoint to remove subjects from a stream, +nil+ if absent.
    def remove_subject_endpoint
      Claims.string_member(@claims, "remove_subject_endpoint")
    end

    # The endpoint to request a verification event, +nil+ if absent.
    def verification_endpoint
      Claims.string_member(@claims, "verification_endpoint")
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect} jwks_uri=#{@jwks_uri.inspect}>"
    end
  end
end
