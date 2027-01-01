# frozen_string_literal: true

module EasySsf
  # How the SETs of a stream are delivered, the +delivery+ member of a stream configuration
  # (SSF 1.0, section 8.1.1). Immutable; the +with_...+ methods return another one.
  class StreamDelivery
    MEMBERS = %w[method endpoint_url authorization_header].freeze
    private_constant :MEMBERS

    # The identifier of the delivery method as it stands in the configuration, see #method.
    attr_reader :method_uri
    # The push endpoint of the receiver or the poll endpoint of the transmitter, +nil+ if absent.
    attr_reader :endpoint_url
    # The +Authorization+ header of a push, +nil+ if absent. A secret.
    attr_reader :authorization_header

    class << self
      # Poll delivery (RFC 8936): the transmitter says where to poll.
      def poll
        new(DeliveryMethod::POLL.uri)
      end

      # Push delivery (RFC 8935) to the endpoint of the receiver as the transmitter reaches it.
      #
      # Raises ArgumentError if the endpoint is empty or has user information.
      def push(endpoint_url, authorization_header: nil)
        raise ArgumentError, "the endpoint URL of a push delivery must not be empty" if Claims.blank?(endpoint_url)
        if Uris.user_information?(endpoint_url)
          # a push is authorized with the authorization_header of the stream (SSF 1.0, section
          # 6.1.1), not with a password in its URL
          raise ArgumentError, "the endpoint URL of a push delivery must not have user information"
        end

        new(DeliveryMethod::PUSH.uri, endpoint_url: endpoint_url, authorization_header: authorization_header)
      end

      # Reads what a peer sent. Lenient: +nil+ unless it is an object with a non-blank +method+;
      # an +endpoint_url+ or +authorization_header+ that is no String is left out. The members a
      # transmitter defines for itself are not read.
      def from_claims(delivery)
        method = Claims.string_member(delivery, "method")
        return nil if method.nil?

        header = delivery["authorization_header"]
        new(method, endpoint_url: Claims.string_member(delivery, "endpoint_url"),
                    authorization_header: header.is_a?(String) ? header : nil)
      end

      # Reads the +delivery+ of a stream request strictly, for a transmitter.
      #
      # Raises StreamRequestError if it is no object, has no +method+, an +endpoint_url+ that is
      # no absolute URL or none for push delivery, or an +authorization_header+ that is no String.
      def parse(delivery)
        raise StreamRequestError.new("delivery", "must be an object") unless delivery.is_a?(Hash)

        method = delivery["method"]
        unless method.is_a?(String) && !Claims.blank?(method)
          raise StreamRequestError.new("delivery.method",
                                       "is required")
        end

        header = delivery["authorization_header"]
        unless header.nil? || header.is_a?(String)
          raise StreamRequestError.new("delivery.authorization_header", "must be a string")
        end

        new(method, endpoint_url: parse_endpoint(delivery["endpoint_url"], method), authorization_header: header)
      end

      private

      def parse_endpoint(url, method)
        if url.nil?
          # also under the name the drafts before SSF 1.0 had for push delivery
          return nil unless DeliveryMethod.from_uri(method).equal?(DeliveryMethod::PUSH)

          raise StreamRequestError.new("delivery.endpoint_url", "is required for push delivery")
        end
        unless url.is_a?(String) && Internal.absolute_url?(url)
          raise StreamRequestError.new("delivery.endpoint_url", "must be an absolute URL")
        end
        if Uris.user_information?(url)
          raise StreamRequestError.new("delivery.endpoint_url", "must not have user information")
        end

        url
      end
    end

    # +method+ is the identifier of the delivery method, see DeliveryMethod#uri; +endpoint_url+
    # the push endpoint of the receiver or the poll endpoint of the transmitter, +nil+ for none;
    # +authorization_header+ the +Authorization+ header the transmitter sends with a push, +nil+
    # for none; +properties+ members a transmitter defines for itself, of which one that is +nil+
    # is left out.
    #
    # Raises ArgumentError if the method is empty, or a property has the name of a member of SSF.
    def initialize(method, endpoint_url: nil, authorization_header: nil, properties: nil)
      raise ArgumentError, "the method of a delivery must not be empty" if Claims.blank?(method)

      @method_uri = Internal.frozen_copy(method)
      @endpoint_url = Claims.blank?(endpoint_url) ? nil : Internal.frozen_copy(endpoint_url)
      @authorization_header = Claims.blank?(authorization_header) ? nil : Internal.frozen_copy(authorization_header)
      @properties = Internal.without_nil(properties, MEMBERS, "a delivery")
      freeze
    end

    # The identifier of the delivery method as it stands in the configuration.
    #
    # The name is the one of the other ports and shadows Object#method; with a name given this
    # is Object#method still, and #method_uri is the same accessor under a name of its own.
    def method(*name)
      name.empty? ? @method_uri : super
    end

    # The members a transmitter defines for itself, as they are sent; a copy.
    def additional_properties
      Internal.deep_copy(@properties)
    end

    # The delivery with another endpoint.
    #
    # Raises ArgumentError if the endpoint has user information.
    def with_endpoint_url(endpoint_url)
      if Uris.user_information?(endpoint_url)
        raise ArgumentError, "the endpoint URL of a delivery must not have user information"
      end

      copy(endpoint_url: endpoint_url)
    end

    # The delivery with another +Authorization+ header, +nil+ for none.
    def with_authorization_header(authorization_header)
      copy(authorization_header: authorization_header)
    end

    # The delivery without its +Authorization+ header, as a transmitter returns it.
    def without_authorization_header
      with_authorization_header(nil)
    end

    # The delivery with a member a transmitter defines for itself; +nil+ takes it out.
    #
    # Raises ArgumentError if the name is empty or the one of a member of SSF.
    def with_property(name, value)
      raise ArgumentError, "the name of a property must not be empty" if Claims.blank?(name)

      copy(properties: @properties.merge(name.to_s => value))
    end

    # The delivery method, of SSF 1.0 or under the name the drafts before it had, a
    # DeliveryMethod; +nil+ if the method is neither push nor poll.
    def delivery_method
      DeliveryMethod.from_uri(@method_uri)
    end

    # Whether the transmitter pushes the SETs.
    def push?
      delivery_method.equal?(DeliveryMethod::PUSH)
    end

    # Whether the receiver polls the SETs.
    def poll?
      delivery_method.equal?(DeliveryMethod::POLL)
    end

    # Whether the method is named as the drafts before SSF 1.0 named it.
    def legacy_method?
      delivery_method&.legacy_uri == @method_uri
    end

    # Whether the other delivery goes the same way: the same method and, unless polled, the same
    # endpoint.
    def same_target_as?(other)
      return false if other.nil? || other.method != @method_uri

      poll? || other.endpoint_url == @endpoint_url
    end

    # The delivery as the member of a stream configuration.
    def claims
      claims = { "method" => @method_uri }
      claims["endpoint_url"] = @endpoint_url unless @endpoint_url.nil?
      claims["authorization_header"] = @authorization_header unless @authorization_header.nil?
      claims.merge!(additional_properties)
    end

    # Whether the other object is a StreamDelivery with the same members.
    def ==(other)
      other.is_a?(StreamDelivery) && other.claims == claims
    end
    alias eql? ==

    # :nodoc:
    def hash
      [@method_uri, @endpoint_url].hash
    end

    # The delivery without its +Authorization+ header, which is a secret.
    def inspect
      "#<#{self.class.name} method=#{@method_uri.inspect} endpoint_url=#{@endpoint_url.inspect} " \
        "authorization_header=#{@authorization_header.nil? ? "(none)" : "(set)"} " \
        "additional_properties=#{@properties.keys.sort.inspect}>"
    end

    private

    def copy(endpoint_url: @endpoint_url, authorization_header: @authorization_header, properties: @properties)
      StreamDelivery.new(@method_uri, endpoint_url: endpoint_url, authorization_header: authorization_header,
                                      properties: properties)
    end
  end

  # Helpers of the library, not API.
  module Internal
    # The additional members without the ones that are +nil+, frozen: SSF gives JSON +null+ no
    # meaning, so a member that is +null+ is one that is not there.
    def self.without_nil(members, known, what)
      (members || {}).each_with_object({}) do |(name, value), result|
        name = name.to_s if name.is_a?(Symbol)
        if !name.is_a?(String) || Claims.blank?(name) || known.include?(name)
          raise ArgumentError, "#{name.inspect} is no additional property of #{what}"
        end

        result[name.dup.freeze] = frozen_copy(value) unless value.nil?
      end.freeze
    end

    # Whether the text is a URL with a scheme and a host and without whitespace.
    def self.absolute_url?(url)
      return false if url.match?(/[[:space:]]/)

      scheme, authority = %r{\A([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?}.match(url)&.captures
      return false if scheme.nil? || authority.nil?

      host = authority.rpartition("@").last
      host = host.start_with?("[") ? host[/\A\[([^\]]*)\]/, 1].to_s : host.partition(":").first
      !host.empty?
    end

    # Whether the members have every value that is expected. What is asked for is never +nil+,
    # so a member the transmitter leaves out or returns as +null+ is another value.
    def self.holds?(members, expected)
      expected.all? { |name, value| same_json?(value, members[name]) }
    end

    # Whether two parsed JSON values are the same value: numbers by their value (+1+ is +1.0+),
    # +true+ and +false+ only themselves, objects whatever the order of their members, arrays in
    # their order.
    def self.same_json?(expected, actual)
      case expected
      when Numeric then actual.is_a?(Numeric) && expected == actual
      when Hash
        actual.is_a?(Hash) && expected.keys.sort == actual.keys.sort &&
          expected.all? { |name, value| same_json?(value, actual[name]) }
      when Array
        actual.is_a?(Array) && expected.length == actual.length &&
          expected.each_with_index.all? { |value, index| same_json?(value, actual[index]) }
      else expected == actual
      end
    end
  end
end
