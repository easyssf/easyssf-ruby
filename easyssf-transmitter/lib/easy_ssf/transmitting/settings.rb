# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What makes one transmitter differ from another: its issuer, the events it supports, the
    # delivery methods it offers, which subjects a stream gets by default and the audience of
    # its SETs; both the metadata it publishes and how it behaves follow from them. A
    # transmitter is one issuer. The port of +SsfTransmitterSettings+ of the Java proof of
    # concept. Immutable.
    class Settings
      # A stream gets the events of all subjects but the ones its receiver removed (SSF 1.0,
      # section 7.1).
      DEFAULT_SUBJECTS_ALL = "ALL"
      # A stream gets the events of the subjects its receiver added.
      DEFAULT_SUBJECTS_NONE = "NONE"
      # The largest SET a transmitter makes unless its settings say otherwise, in bytes: 64 KB
      # less one, which is what a +TEXT+ column holds on MySQL and MariaDB, as in the other
      # ports, and well below what a receiver takes in a push.
      DEFAULT_MAX_SET_SIZE = 65_535

      # The issuer, an +https+ URL (+http+ on a loopback address), without a slash at its end.
      # The endpoints are below it, the metadata at <tt>/.well-known/ssf-configuration</tt>
      # before its path (SSF 1.0, section 7.2).
      attr_reader :issuer
      # The event type URIs a stream can deliver.
      attr_reader :events_supported
      # The delivery methods offered, DeliveryMethod values.
      attr_reader :delivery_methods
      # Which subjects a stream gets the events of: +ALL+ but the ones its receiver removed, or
      # +NONE+ but the ones it added.
      attr_reader :default_subjects
      # Whether receivers add and remove subjects. If not, the metadata names neither endpoint
      # and a request to them is answered with 404.
      attr_reader :subject_management_enabled
      # The +spec_urn+ of the authorization schemes of the management endpoints.
      attr_reader :authorization_schemes
      # The most SETs one poll response carries.
      attr_reader :max_poll_events
      # How large a SET may be once it is signed (JWS compact serialization), in bytes. An event
      # that makes a larger one is refused when it is published.
      attr_reader :max_set_size
      # How often a receiver may ask for a verification of a stream, in seconds; a request that
      # comes sooner is answered with 429 and +Retry-After+. Zero takes the limit away.
      attr_reader :min_verification_interval
      # The +http+ URLs the transmitter pushes to, as patterns (<tt>http://localhost:9001/*</tt>),
      # for development; none by default.
      attr_reader :insecure_push_endpoint_urls
      # Gives a receiver a stream that is pushed to and one it polls, with different event
      # types, in place of one stream.
      attr_reader :stream_per_delivery_method

      # +issuer+ is the issuer. +events_supported+ are the event types a stream can deliver, by
      # alias or URI, and the name of an event family for all its event types; those of CAEP,
      # RISC and SCIM Events the library has a constant for if +nil+. +audience+ gives the
      # audiences of the SETs for a receiver, by its name: anything that responds to +call+;
      # the name of the receiver if +nil+. The others are the readers of this class.
      #
      # Raises ArgumentError if the issuer is refused by Transmitting.check_issuer, a delivery
      # method is missing, +default_subjects+ is neither +ALL+ nor +NONE+, an event type is
      # none, or a pattern of +insecure_push_endpoint_urls+ is none.
      def initialize(issuer, events_supported: nil, delivery_methods: [DeliveryMethod::PUSH, DeliveryMethod::POLL],
                     default_subjects: DEFAULT_SUBJECTS_ALL, subject_management_enabled: true,
                     authorization_schemes: ["urn:ietf:rfc:6750"], audience: nil, max_poll_events: 100,
                     max_set_size: DEFAULT_MAX_SET_SIZE, min_verification_interval: 60,
                     insecure_push_endpoint_urls: [], stream_per_delivery_method: false)
        Transmitting.check_issuer(issuer)
        @delivery_methods = delivery_methods.map { |method| DeliveryMethod.of(method) }.uniq.freeze
        raise ArgumentError, "a transmitter offers at least one delivery method" if @delivery_methods.empty?
        unless [DEFAULT_SUBJECTS_ALL, DEFAULT_SUBJECTS_NONE].include?(default_subjects)
          raise ArgumentError, "default_subjects must be ALL or NONE"
        end
        raise ArgumentError, "max_set_size must be more than 0" unless max_set_size.positive?

        PushEndpointPolicy.validate_patterns(insecure_push_endpoint_urls)
        @issuer = issuer.sub(%r{/+\z}, "").freeze
        # an alias, a URI, or the name of an event family for all its event types
        @events_supported = EventTypes.resolve_all(events_supported || EventTypes.deliverable).freeze
        @default_subjects = default_subjects
        @subject_management_enabled = subject_management_enabled ? true : false
        @authorization_schemes = authorization_schemes.to_a.dup.freeze
        @audience = audience
        @max_poll_events = max_poll_events
        @max_set_size = max_set_size
        @min_verification_interval = min_verification_interval
        @insecure_push_endpoint_urls = insecure_push_endpoint_urls.to_a.dup.freeze
        @stream_per_delivery_method = stream_per_delivery_method ? true : false
        freeze
      end

      # The audiences of the SETs for the receiver of that name.
      def audience_of(receiver)
        @audience.nil? ? [receiver] : Array(@audience.call(receiver))
      end

      # -- where the endpoints are --------------------------------------------------------------

      # Where the metadata is published: <tt>/.well-known/ssf-configuration</tt> between the
      # host and the path of the issuer (SSF 1.0, section 7.2).
      def metadata_url
        origin, path = %r{\A([^:]+://[^/]*)(.*)\z}.match(@issuer).captures
        "#{origin}/.well-known/ssf-configuration#{path}"
      end

      # Where the JWK Set is published.
      def jwks_url
        "#{@issuer}/jwks"
      end

      # The stream configuration endpoint (SSF 1.0, section 8.1.1).
      def configuration_url
        "#{@issuer}/streams"
      end

      # The stream status endpoint (section 8.1.2).
      def status_url
        "#{@issuer}/status"
      end

      # The endpoint to add a subject (section 8.1.3.2). Without the colon the examples of the
      # specification have, which some HTTP clients and proxies send percent-encoded; a receiver
      # has the endpoints from the metadata.
      def add_subject_url
        "#{@issuer}/subjects/add"
      end

      # The endpoint to remove a subject (section 8.1.3.3).
      def remove_subject_url
        "#{@issuer}/subjects/remove"
      end

      # The verification endpoint (section 8.1.4.2).
      def verification_url
        "#{@issuer}/verify"
      end

      # The poll endpoint of a stream (RFC 8936).
      def poll_url(stream_id)
        "#{@issuer}/poll/#{stream_id}"
      end

      # The transmitter metadata (SSF 1.0, section 7.1), a TransmitterMetadata.
      def metadata
        subjects = @subject_management_enabled
        TransmitterMetadata.of(
          @issuer, spec_version: SpecVersion::SSF_1_0, jwks_uri: jwks_url,
                   delivery_methods_supported: @delivery_methods,
                   configuration_endpoint: configuration_url, status_endpoint: status_url,
                   add_subject_endpoint: subjects ? add_subject_url : nil,
                   remove_subject_endpoint: subjects ? remove_subject_url : nil,
                   verification_endpoint: verification_url, authorization_schemes: @authorization_schemes,
                   default_subjects: @default_subjects
        )
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} issuer=#{@issuer.inspect}>"
      end
    end
  end
end
