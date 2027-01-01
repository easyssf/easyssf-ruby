# frozen_string_literal: true

module EasySsf
  # What a receiver asks of a stream (SSF 1.0, section 8.1.1): the members it may set, when it
  # creates, updates or replaces one. A member that is +nil+ is one the request does not say,
  # which an update leaves as it is. Immutable. The port of +SsfStreamRequest+ of the Java
  # library, whose builder the keywords of the constructor are.
  class StreamRequest
    MEMBERS = %w[
      stream_id iss aud events_supported events_requested events_delivered delivery min_verification_interval
      inactivity_timeout description
    ].freeze
    private_constant :MEMBERS

    # How the SETs are delivered, a StreamDelivery; +nil+ if the request does not say.
    attr_reader :delivery
    # The event type URIs asked for, a frozen Array; +nil+ if the request does not say.
    attr_reader :events_requested
    # The description, +nil+ if the request does not say.
    attr_reader :description

    class << self
      # A request with the event types a peer named, or that were resolved before: an alias is
      # the event type it stands for, and the name of an event family is no event type. Families
      # are for what an application says, see the constructor.
      def as_sent(delivery: nil, events_requested: nil, description: nil, properties: nil)
        sent = events_requested&.map { |event| EventTypes.resolve(event) }&.uniq
        new(delivery: delivery, description: description, properties: properties, sent: sent || [], said: !sent.nil?)
      end

      # A stream the transmitter pushes events to.
      #
      # +endpoint_url+ is the push endpoint of the receiver as the transmitter reaches it,
      # +authorization_header+ the +Authorization+ header the transmitter has to send (+nil+ for
      # none), +events_requested+ the requested event types (alias, URI or family).
      def push(endpoint_url, authorization_header: nil, events_requested: [], description: nil)
        new(delivery: StreamDelivery.push(endpoint_url, authorization_header: authorization_header),
            events_requested: events_requested, description: Claims.blank?(description) ? nil : description)
      end

      # A stream the receiver polls events from.
      def poll(events_requested: [], description: nil)
        new(delivery: StreamDelivery.poll, events_requested: events_requested,
            description: Claims.blank?(description) ? nil : description)
      end

      # Reads the body of a stream request strictly, for a transmitter: +delivery+,
      # +events_requested+ and +description+, each only if present. The members a transmitter
      # supplies (+iss+, +aud+, ...) and those it defines for itself are not read.
      #
      # Raises StreamRequestError if a member has not the form SSF 1.0, section 8.1.1 gives it,
      # with the member that was refused.
      def parse(claims)
        delivery = claims["delivery"].nil? ? nil : StreamDelivery.parse(claims["delivery"])
        events = claims["events_requested"]
        unless events.nil? || (events.is_a?(Array) && events.all?(String))
          raise StreamRequestError.new("events_requested", "must be an array of strings")
        end

        description = claims["description"]
        unless description.nil? || description.is_a?(String)
          raise StreamRequestError.new("description", "must be a string")
        end

        as_sent(delivery: delivery, events_requested: events, description: description)
      end

      # Reads what a peer sent, leniently: a member that has not its form is one the request
      # does not say.
      def from_claims(claims)
        return new unless claims.is_a?(Hash) && !claims.empty?

        events = claims["events_requested"]
        description = claims["description"]
        delivery = StreamDelivery.from_claims(claims["delivery"])
        if !delivery.nil? && Uris.user_information?(delivery.endpoint_url)
          # as every member that cannot be read: an endpoint with user information is one that
          # is not named. A transmitter reads the streams it keeps this way, and one stream that
          # was taken before such an endpoint was refused must not keep the others from being
          # read
          delivery = StreamDelivery.new(delivery.method, authorization_header: delivery.authorization_header,
                                                         properties: delivery.additional_properties)
        end
        as_sent(delivery: delivery, events_requested: events.is_a?(Array) ? events.grep(String) : nil,
                description: description.is_a?(String) ? description : nil)
      end
    end

    # +delivery+ is how the SETs are delivered, a StreamDelivery; +events_requested+ the event
    # types asked for, which are resolved and kept without duplicates: an alias, a URI, or the
    # name of an event family for all its event types (EventTypes.resolve_all); +description+ a
    # description of the stream; +properties+ members a transmitter defines for itself, sent as
    # they are, of which one that is +nil+ is left out. +sent+ and +said+ are not API, see
    # as_sent.
    #
    # Raises ArgumentError if a property has the name of a member of a stream configuration, a
    # name among the event types is none, a family is asked for that has no event types known by
    # name, or the endpoint of the delivery has user information.
    def initialize(delivery: nil, events_requested: nil, description: nil, properties: nil, sent: nil, said: false)
      if !delivery.nil? && Uris.user_information?(delivery.endpoint_url)
        # also for a delivery that was made with the constructor of StreamDelivery
        raise ArgumentError, "the endpoint URL of a delivery must not have user information"
      end

      @delivery = delivery
      @events_requested =
        if said then Internal.frozen_copy(sent)
        elsif events_requested.nil? then nil
        else Internal.frozen_copy(EventTypes.resolve_all(events_requested))
        end
      @description = description.nil? ? nil : Internal.frozen_copy(description)
      @properties = Internal.without_nil(properties, MEMBERS, "a stream request")
      freeze
    end

    # The members a transmitter defines for itself, as they are sent; a copy.
    def additional_properties
      Internal.deep_copy(@properties)
    end

    # The request with a member a transmitter defines for itself; +nil+ takes it out.
    #
    # Raises ArgumentError if the name is empty or the one of a member of a stream configuration.
    def with_property(name, value)
      raise ArgumentError, "the name of a property must not be empty" if Claims.blank?(name)

      StreamRequest.as_sent(delivery: @delivery, events_requested: @events_requested, description: @description,
                            properties: @properties.merge(name.to_s => value))
    end

    # This request with what the other one says in place of what this one says: how an update
    # (+PATCH+) changes a stream.
    def merge(changes)
      StreamRequest.as_sent(
        delivery: changes.delivery || @delivery, events_requested: changes.events_requested || @events_requested,
        description: changes.description || @description,
        properties: @properties.merge(changes.additional_properties)
      )
    end

    # The request as the body of a create, update or replace.
    def claims
      claims = {}
      claims["delivery"] = @delivery.claims unless @delivery.nil?
      claims["events_requested"] = @events_requested.dup unless @events_requested.nil?
      claims["description"] = @description unless @description.nil?
      claims.merge!(additional_properties)
    end

    # Whether the other object is a StreamRequest with the same members.
    def ==(other)
      other.is_a?(StreamRequest) && other.claims == claims
    end
    alias eql? ==

    # :nodoc:
    def hash
      [@delivery, @events_requested, @description].hash
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} delivery=#{@delivery.inspect} events_requested=#{@events_requested.inspect} " \
        "description=#{@description.inspect} additional_properties=#{@properties.keys.sort.inspect}>"
    end
  end
end
