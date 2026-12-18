# frozen_string_literal: true

module EasySsf
  # The base of the closed enumerations (DeliveryMethod, SubjectCompatibilityMode, Caep::Kind, ...):
  # a fixed set of frozen instances held in constants, each with the string that names it in
  # configuration, logs and metric tags.
  #
  #   class DeliveryMethod < Enum
  #     PUSH = value("push")
  #     POLL = value("poll")
  #   end
  #
  #   DeliveryMethod.of(:push)        # => DeliveryMethod::PUSH
  #   DeliveryMethod.from_value("x")  # => nil
  #
  # Sets the specification may extend (subject formats, error codes, event type URIs) are not
  # enumerations but String constants.
  class Enum
    # The string that names the value, frozen.
    attr_reader :value

    class << self
      # The values of the enumeration in the order of their definition.
      def values
        (@values ||= []).dup
      end

      # The value named by the given string or symbol, +nil+ for anything else. Lenient.
      def from_value(value)
        name = value.to_s if value.is_a?(String) || value.is_a?(Symbol)
        (@values ||= []).find { |candidate| candidate.value == name }
      end

      # The value itself, or the one named by the given string or symbol, so that an API takes
      # <tt>:push</tt> as well as <tt>DeliveryMethod::PUSH</tt>.
      #
      # Raises ArgumentError for anything else.
      def of(value)
        return value if value.is_a?(self)

        from_value(value) or raise ArgumentError, "#{value.inspect} is not one of #{name}: #{values.join(", ")}"
      end

      private

      # Defines a value; assign it to a constant.
      def value(name)
        instance = new(name)
        (@values ||= []) << instance
        instance
      end
    end

    private_class_method :new

    def initialize(value)
      @value = -value.to_s
      freeze
    end

    # The string that names the value.
    def to_s
      @value
    end

    # The name as a symbol.
    def to_sym
      @value.to_sym
    end

    def inspect
      "#<#{self.class.name} #{@value}>"
    end
  end
end
