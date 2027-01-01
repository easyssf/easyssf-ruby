# frozen_string_literal: true

module EasySsf
  # Refuses a SET that was issued longer ago (+iat+) than its events may be old: by the event
  # type, by the namespace its URI starts with, by the family of the event type, or for every
  # event. What is said of an event type comes before what is said of a namespace, the longest
  # first, that before its family, and that before what holds for all; an event nothing is said
  # of may have any age. A SET with several events is held to the shortest of their ages. A SET
  # that is too old is refused with +invalid_request+. The port of +SsfSetMaxAgePolicy+ of the
  # Java library.
  #
  # RFC 8417 does not limit the age of a SET, and a transmitter delivers one again that could not
  # be delivered, for hours or days, with the +iat+ it had: a limit has to be longer than the
  # transmitter keeps trying, or SETs are lost that way. It is for events that are worth nothing,
  # or do harm, when they come late, and for profiles that demand fresh ones. The age is taken as
  # it is, without a clock skew: the limit is to be chosen with room for one.
  #
  # Two policies that say the same of every event, by the same clock, are equal, so that a policy
  # made of a configuration a second time is not added to a verifier a second time.
  class MaxAgePolicy
    include SetPolicy

    # +max_age+ is how old a SET may be whose events nothing else is said of, in seconds, +nil+
    # for any age; +by_family+ how old a SET with an event of an EventFamily may be; +by_event_type+
    # how old one with an event of a type (alias or URI) may be; +by_namespace+ how old one may be
    # with an event whose type URI starts with the text: the event types of a profile the library
    # has no family for, or of an application. +clock+ tells the time, for a test that lets it pass.
    #
    # Raises ArgumentError if an age is not positive, a namespace is empty or does not start with
    # the scheme of a URI (<tt>foo/</tt> for instance, which is the start of no event type), or
    # an event type is neither an absolute URI nor a known alias: each would be a limit for
    # nothing.
    def initialize(max_age = nil, by_family: nil, by_event_type: nil, by_namespace: nil, clock: nil)
      @max_age = max_age.nil? ? nil : positive(max_age)
      @by_family = (by_family || {}).to_h { |family, age| [family, positive(age)] }.freeze
      @by_event_type = (by_event_type || {}).to_h do |event_type, age|
        resolved = EventTypes.resolve(event_type)
        # an alias nobody registered would be a limit for nothing
        if Claims.blank?(resolved) || EventTypes.resolve_name(resolved) != resolved
          raise ArgumentError, "an event type must be an event type URI or an alias of one: #{event_type.inspect}"
        end

        [resolved, positive(age)]
      end.freeze
      (by_namespace || {}).each_key do |namespace|
        raise ArgumentError, "a namespace must not be empty" if Claims.blank?(namespace)
        next if Internal.starts_a_uri?(namespace)

        # an event type is an absolute URI (RFC 8417, section 2.2), which starts with a scheme
        # (RFC 3986, section 3.1): what starts otherwise is the start of no event type
        raise ArgumentError,
              "a namespace must be what absolute URIs start with, a scheme at least: #{namespace.to_s.inspect}"
      end

      # the longest first
      @by_namespace = (by_namespace || {}).map { |namespace, age| [namespace.to_s, positive(age)] }
                                          .sort_by { |namespace, _| [-namespace.length, namespace] }.to_h.freeze
      @clock = clock || SYSTEM_CLOCK
      freeze
    end

    # A policy from the names a configuration has: the name of a family (+caep+, +risc+, +scim+,
    # +ssf+ or a registered one, in any case), what the URIs of some event types start with if it
    # ends with <tt>/</tt> or <tt>:</tt>, which begins with the scheme of a URI, and an event
    # type otherwise, by URI or by alias. A
    # configuration does not always keep the case of a name, an environment variable for
    # instance: an alias is found whatever its case is, if only one alias is written that way.
    #
    # +max_age+ is the age for every other event in seconds, +nil+ for any; +by_name+ the ages by
    # those names.
    #
    # Raises ArgumentError if a name is none of these, so that a limit is never one for nothing,
    # or an age is not positive.
    def self.of_names(max_age, by_name, clock: nil)
      by_family = {}
      by_event_type = {}
      by_namespace = {}
      by_name.each do |name, age|
        name = name.to_s
        family = EventFamily.named(name)
        if !family.nil?
          by_family[family] = age
        elsif name.end_with?("/", ":")
          by_namespace[name] = age
        else
          resolved = EventTypes.resolve_name(name)
          if resolved.nil?
            raise ArgumentError,
                  "#{name.inspect} is no event type: not the URI of one, no alias, no family " \
                  "(#{EventFamily.names.join(", ")}) and not what URIs start with, which ends in / or :"
          end
          by_event_type[resolved] = age
        end
      end
      new(max_age, by_family: by_family, by_event_type: by_event_type, by_namespace: by_namespace, clock: clock)
    end

    # How old a SET with an event of that type (alias or URI) may be, in seconds; +nil+ for any age.
    def max_age_of(event_type)
      resolved = EventTypes.resolve(event_type)
      of_type = @by_event_type[resolved]
      return of_type unless of_type.nil?

      _, of_namespace = @by_namespace.find { |namespace, _| resolved.start_with?(namespace) }
      return of_namespace unless of_namespace.nil?

      # of the families that have a limit, the one with the longest namespace: an application
      # may have registered one inside another
      family = @by_family.keys.select { |limited| resolved.start_with?(limited.namespace) }
                         .max_by { |limited| limited.namespace.length }
      family.nil? ? @max_age : @by_family[family]
    end

    # Whether nothing is said of any event, so that no SET is refused.
    def empty?
      @max_age.nil? && @by_family.empty? && @by_event_type.empty? && @by_namespace.empty?
    end

    # Implements SetPolicy.
    def check(token)
      limited = token.events.keys.filter_map do |event_type|
        max_age = max_age_of(event_type)
        [event_type, max_age] unless max_age.nil?
      end
      strictest, shortest = limited.min_by { |_, max_age| max_age }
      return if shortest.nil? || token.issued_at >= @clock.call - shortest

      raise RejectedError.new(
        ErrorCode::INVALID_REQUEST,
        "The SET was issued more than #{text(shortest)} ago, which is how old one with the event " \
        "#{EventTypes.alias_of(strictest)} may be"
      )
    end

    # Whether the other object is a MaxAgePolicy with the same limits and the same clock.
    def ==(other)
      other.is_a?(MaxAgePolicy) && other.state == state
    end
    alias eql? ==

    # :nodoc:
    def hash
      state.hash
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} max_age=#{@max_age.inspect} by_family=#{@by_family.transform_keys(&:name)} " \
        "by_event_type=#{@by_event_type} by_namespace=#{@by_namespace}>"
    end

    protected

    def state
      [@max_age, @by_family, @by_event_type, @by_namespace, @clock]
    end

    private

    def positive(age)
      raise ArgumentError, "a maximum age must be positive: #{age.inspect}" unless age.is_a?(Numeric) && age.positive?

      age
    end

    def text(age)
      age == age.to_i ? "#{age.to_i}s" : "#{age}s"
    end
  end

  # Private helpers of the receiver, not API.
  module Internal
    # Whether a text is what absolute URIs start with: it begins with the scheme of a URI (RFC
    # 3986, section 3.1).
    def self.starts_a_uri?(text)
      text.to_s.match?(/\A[A-Za-z][A-Za-z0-9+.-]*:/)
    end
  end
end
