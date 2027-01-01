# frozen_string_literal: true

module EasySsf
  # The event types of a specification, or of an application, by what their URIs begin with. A
  # family is known by the namespace of its event types, so a later event type of a specification
  # is of its family before easyssf has a constant for it.
  #
  # SSF, CAEP, RISC and SCIM are the families of the specifications that are final.
  # EventFamily.register adds one: of an application, or of a profile that is still a draft, the
  # Workload Identity Shared Events profile (OpenID WISE) for instance, whose namespace may still
  # change and which easyssf therefore has no constant for. A registered family is found and
  # named like the others. Not an enumeration: use EventFamily.values for all of them.
  class EventFamily
    # The name a configuration refers to the family by.
    attr_reader :name
    # What the event type URIs of the family begin with.
    attr_reader :namespace

    # Not API: families are made by EventFamily.register.
    def initialize(name, namespace, built_in)
      @name = -name
      @namespace = -namespace
      @built_in = built_in
      freeze
    end
    private_class_method :new

    @families = {}

    class << self
      # Registers a family of event types under a name a configuration can refer to it by,
      # <tt>set-validation.event-max-age.<name></tt> for instance, with what the URIs of its
      # event types begin with. Registering a family that exists with that namespace returns it.
      #
      # Raises ArgumentError if the name holds whitespace, a <tt>:</tt> or a <tt>/</tt> (it could
      # be taken for a URI), the namespace is no absolute URI that ends with <tt>/</tt> or
      # <tt>:</tt>, the name or the namespace is the one of another family, or the name is an
      # alias of an event type in any case: a name is a family or an alias, never both.
      def register(name, namespace)
        Internal::EVENT_NAMES_LOCK.synchronize do
          existing = EventTypes.check_family(name, namespace)
          next existing unless existing.nil?

          @families[Internal.fold(name)] = new(name, namespace, false)
        end
      end

      # All families, those of the specifications first, then the registered ones in the order
      # they were registered.
      def values
        Internal::EVENT_NAMES_LOCK.synchronize { @families.values }
      end

      # The family of that name, whatever its case is; +nil+ if there is none. A Symbol is read
      # as its name.
      def named(name)
        name = name.name if name.is_a?(Symbol)
        return nil unless name.is_a?(String)

        Internal::EVENT_NAMES_LOCK.synchronize { @families[Internal.fold(name)] }
      end

      # The names of the families as a configuration writes them, for a message that says which
      # there are: in lower case where that is a name the family is found by, and as it was
      # registered otherwise, as lower case is not the same name for every letter.
      def names
        values.map do |family|
          lower = family.name.downcase
          named(lower).equal?(family) ? lower : family.name
        end
      end

      # The family whose namespace the URI is in, +nil+ if it is in none. Of two namespaces of
      # which one begins with the other, the longer one is the family of an event type.
      def of(event_type_uri)
        return nil unless event_type_uri.is_a?(String)

        values.select { |family| event_type_uri.start_with?(family.namespace) }
              .max_by { |family| family.namespace.length }
      end

      private

      def built_in(name, namespace)
        @families[Internal.fold(name)] = new(name, namespace, true)
      end
    end

    # The events about a stream itself (SSF 1.0, section 8.1.4 and 8.1.5): verification and
    # stream updated. A receiver does not ask for them and a transmitter does not list them as
    # supported.
    SSF = built_in("SSF", EventTypes::SSF_NAMESPACE)
    # The events of the Continuous Access Evaluation Profile (CAEP 1.0).
    CAEP = built_in("CAEP", EventTypes::CAEP_NAMESPACE)
    # The events of the Risk Incident Sharing and Coordination Profile (RISC 1.0).
    RISC = built_in("RISC", EventTypes::RISC_NAMESPACE)
    # SCIM Events (RFC 9967).
    SCIM = built_in("SCIM", EventTypes::SCIM_NAMESPACE)

    # Names event types of this family, each by what follows the namespace in its URI:
    # +workload-disabled+ for
    # <tt>https://schemas.openid.net/secevent/wise/event-type/workload-disabled</tt>. Each gets
    # the alias the event types of the specifications have, the name of the family and the name
    # of the event type in Pascal case (alias_of, +WiseWorkloadDisabled+), by which it is named
    # wherever an event type is, and all of them together by the name of the family, see
    # EventTypes.resolve_all. Returns this family.
    #
    # Raises ArgumentError if a name is no name of an event type of this family (event_type), or
    # its alias is taken by another event type or is the name of a family. What was named before
    # it stays registered.
    def register_event_types(*event_names)
      event_names.each { |event_name| EventTypes.register_alias(alias_of(event_name), event_type(event_name)) }
      self
    end

    # The URI of an event type of this family by its name, which is what follows the namespace:
    # +credential-issued+ is
    # <tt>https://schemas.openid.net/secevent/wise/event-type/credential-issued</tt>. The name
    # may begin with the separator the namespace ends with, <tt>/credential-issued</tt>, and may
    # be the whole URI, if it is one of this family.
    #
    # Raises ArgumentError for a URI of another namespace, a name that is empty or holds
    # whitespace, and a name that makes no absolute URI (RFC 8417, section 2.2 has event types as
    # URIs), <tt>broken%zz</tt> for instance.
    def event_type(event_name)
      @namespace + Internal.event_name(@name, @namespace, event_name)
    end

    # The alias of an event type of this family, as the event types of the specifications have
    # theirs: the name of the family and the name of the event type, each word with a capital,
    # without what is between the words. +session-revoked+ of +CAEP+ is +CaepSessionRevoked+,
    # <tt>prov:create:full</tt> of +SCIM+ is +ScimProvCreateFull+. An event type of a
    # specification that has an alias has that one, which is not always the one this convention
    # makes: +SsfStreamVerification+, +ScimMiscAsyncResponse+.
    #
    # +event_name+ is the name of the event type, as it ends its URI, or what event_type takes
    # for it. Raises ArgumentError as event_type does.
    def alias_of(event_name)
      Internal.family_alias(@name, @namespace, @built_in, event_name)
    end

    # Whether the family is one of a specification that is final, and no registered one.
    def built_in?
      @built_in
    end

    # The name.
    def to_s
      @name
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} #{@name}>"
    end
  end
end
