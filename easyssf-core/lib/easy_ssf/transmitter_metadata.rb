# frozen_string_literal: true

module EasySsf
  # The +spec_version+ of the final SSF 1.0 specification.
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

    def initialize(issuer, jwks_uri, claims = nil)
      @issuer = issuer
      @jwks_uri = Claims.blank?(jwks_uri) ? nil : jwks_uri
      @claims = claims || {}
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
