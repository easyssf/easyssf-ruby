# frozen_string_literal: true

module EasySsf
  # Helpers of the receiver, not API.
  module Internal
    # The base of the classes of the ReceiverConfig tree: declares the settings of a section with
    # their types and defaults and derives from them the accessors, the keyword constructor,
    # equality, an +inspect+ without secrets, and the binding from and to a Hash.
    class ConfigSection
      class << self
        # The settings of the section in the order of their declaration, inherited ones first.
        def settings
          inherited = superclass.respond_to?(:settings) ? superclass.settings : []
          inherited + (@settings ||= [])
        end

        # A section bound from the Hash: every setting from its kebab-case (or snake_case) key,
        # String or Symbol, the defaults where the Hash has no value, a failure where it has one
        # of the wrong type and, when strict, where it has a key that is no setting.
        def bind(hash, prefix, failures, strict)
          values = hash.to_h { |key, value| [key.to_s.tr("_", "-"), value] }
          known = settings.map(&:key)
          if strict
            values.each_key do |key|
              next if known.include?(key)

              failures << "#{prefix}.#{key}: unknown setting#{Internal.did_you_mean(key, known)}"
            end
          end
          arguments = {}
          settings.each do |setting|
            value = values[setting.key]
            next if value.nil?

            bound = Internal.bind_value(setting, value, "#{prefix}.#{setting.key}", failures, strict)
            arguments[setting.name] = bound unless UNBOUND.equal?(bound)
          end
          new(**arguments)
        end

        private

        # Declares a setting: an accessor and a keyword of the constructor. A +secret+ setting
        # never shows in +inspect+.
        def setting(name, type, default = nil, secret: false)
          (@settings ||= []) << Setting.new(name: name, type: type, default: default, secret: secret)
          attr_accessor name
        end
      end

      # Takes the settings as keyword arguments; the ones not given have their defaults.
      #
      # Raises ArgumentError for a keyword that is no setting of the section.
      def initialize(**values)
        settings = self.class.settings
        unknown = values.keys - settings.map(&:name)
        raise ArgumentError, "unknown setting(s) of #{self.class.name}: #{unknown.join(", ")}" unless unknown.empty?

        settings.each do |setting|
          value = values.fetch(setting.name) { setting.initial }
          instance_variable_set(:"@#{setting.name}", value)
        end
      end

      # Whether the other object is a section of the same class with the same settings.
      def ==(other)
        other.class == self.class &&
          self.class.settings.all? { |setting| public_send(setting.name) == other.public_send(setting.name) }
      end

      # The section with its settings, the secrets left out (client secret, access token, the
      # expected +Authorization+ header, the headers sent to the transmitter).
      def inspect
        shown = self.class.settings.reject(&:secret).map do |setting|
          "#{setting.name}=#{public_send(setting.name).inspect}"
        end
        "#<#{self.class.name} #{shown.join(", ")}>"
      end

      # The section as a Hash with kebab-case String keys and durations as text (<tt>"1m30s"</tt>),
      # what ReceiverConfig.from_hash reads back. A setting that is +nil+ stays +nil+.
      def to_h
        self.class.settings.to_h { |setting| [setting.key, Internal.unbind_value(setting, public_send(setting.name))] }
      end
    end

    # Returned by bind_value for a value that did not fit: the default is kept.
    UNBOUND = Object.new.freeze

    # The value of a setting bound from what a configuration file holds, UNBOUND and a failure if
    # it is of the wrong type.
    def self.bind_value(setting, value, key, failures, strict)
      type = setting.type
      case type
      when :boolean
        return value if [true, false].include?(value)

        failures << "#{key}: must be true or false (value: #{value.inspect})"
      when :integer
        return value if value.is_a?(Integer)

        failures << "#{key}: must be an integer (value: #{value.inspect})"
      when :string
        # absent is nil, never "": an empty value of a setting without a default is no value
        return value.empty? && setting.default.nil? ? UNBOUND : value if value.is_a?(String)

        failures << "#{key}: must be a string (value: #{value.inspect})"
      when :data_size
        begin
          return DataSize.parse(value)
        rescue ArgumentError
          failures << "#{key}: must be a data size such as \"4MB\", \"512KB\" or a number of bytes " \
                      "(value: #{value.inspect})"
        end
      when :duration
        begin
          return EasySsf.parse_duration(value)
        rescue ArgumentError
          failures << "#{key}: must be a duration such as \"30s\", \"24h\" or a number of seconds " \
                      "(value: #{value.inspect})"
        end
      when :strings
        return value.dup if value.is_a?(Array) && value.all?(String)

        failures << "#{key}: must be a list of strings (value: #{value.inspect})"
      when :string_map
        if !value.is_a?(Hash)
          failures << "#{key}: must be a mapping (value: #{value.inspect})"
        elsif value.each_value.all?(String)
          return value.transform_keys(&:to_s)
        else
          failures << "#{key}: must be a mapping of strings (value: #{value.inspect})"
        end
      when :duration_map
        return bind_durations(value, key, failures) if value.is_a?(Hash)

        failures << "#{key}: must be a mapping (value: #{value.inspect})"
      when :families
        return bind_families(value, key, failures, strict) if value.is_a?(Hash)

        failures << "#{key}: must be a mapping (value: #{value.inspect})"
      when Hash
        return bind_sections(type.values.first, value, key, failures, strict) if value.is_a?(Hash)

        failures << "#{key}: must be a mapping (value: #{value.inspect})"
      else
        return type.bind(value, key, failures, strict) if value.is_a?(Hash)

        failures << "#{key}: must be a mapping (value: #{value.inspect})"
      end
      UNBOUND
    end

    # Sections by name, bound from a Hash of Hashes.
    def self.bind_sections(section, value, key, failures, strict)
      value.each_with_object({}) do |(name, element), bound|
        if element.is_a?(Hash)
          bound[name.to_s] = section.bind(element, "#{key}.#{name}", failures, strict)
        else
          failures << "#{key}.#{name}: must be a mapping (value: #{element.inspect})"
        end
      end
    end

    # Durations by name, bound from a Hash.
    def self.bind_durations(value, key, failures)
      value.each_with_object({}) do |(name, element), bound|
        bound[name.to_s] = EasySsf.parse_duration(element)
      rescue ArgumentError
        failures << "#{key}.#{name}: must be a duration such as \"30s\", \"24h\" or a number of seconds " \
                    "(value: #{element.inspect})"
      end
    end

    # The families of +event-families+: each its namespace as text, or a mapping with +namespace+
    # and +event-types+.
    def self.bind_families(value, key, failures, strict)
      value.each_with_object({}) do |(name, element), bound|
        if element.is_a?(String)
          bound[name.to_s] = element
        elsif element.is_a?(Hash)
          family = bind_family(element, "#{key}.#{name}", failures, strict)
          bound[name.to_s] = family unless family.nil?
        else
          failures << "#{key}.#{name}: must be a namespace or a mapping with one (value: #{element.inspect})"
        end
      end
    end

    # One family of +event-families+ given as a mapping, +nil+ and a failure if it does not fit.
    def self.bind_family(element, key, failures, strict)
      members = element.to_h { |member, member_value| [member.to_s.tr("_", "-"), member_value] }
      known = %w[namespace event-types]
      if strict
        (members.keys - known).each do |member|
          failures << "#{key}.#{member}: unknown setting#{did_you_mean(member, known)}"
        end
      end
      namespace = members["namespace"]
      named = members["event-types"]
      if !namespace.is_a?(String)
        failures << "#{key}.namespace: must be a string (value: #{namespace.inspect})"
      elsif named.nil?
        return EventFamilySettings.new(namespace: namespace)
      elsif named.is_a?(Array) && named.all?(String)
        return EventFamilySettings.new(namespace: namespace, event_types: named)
      else
        failures << "#{key}.event-types: must be a list of strings (value: #{named.inspect})"
      end
      nil
    end

    # The value of a setting as a configuration file holds it.
    def self.unbind_value(setting, value)
      case value
      when nil then nil
      when ConfigSection then value.to_h
      when Hash then value.to_h { |name, element| [name.to_s, unbind_element(setting, element)] }
      when Array then value.dup
      when Enum then value.to_s
      when Numeric then setting.type == :duration ? EasySsf.format_duration(value) : value
      else value
      end
    end

    # An element of a mapping as a configuration file holds it.
    def self.unbind_element(setting, element)
      case element
      when ConfigSection then element.to_h
      when EventFamilySettings then { "namespace" => element.namespace, "event-types" => element.event_types.dup }
      when Numeric then setting.type == :duration_map ? EasySsf.format_duration(element) : element
      else element
      end
    end

    # <tt>", did you mean 'expected-auth-header'?"</tt> for the known key the given one resembles,
    # +nil+ when none does. The key that resembles it most, by the measure of Python's
    # <tt>difflib.get_close_matches</tt> with its cutoff of 0.6, so that the ports suggest the same.
    def self.did_you_mean(key, known)
      best = known.map { |candidate| [similarity(candidate, key), candidate] }.select { |ratio, _| ratio >= 0.6 }.max
      best.nil? ? nil : ", did you mean '#{best[1]}'?"
    end

    # How much two strings resemble each other, from 0 to 1: twice the number of characters in
    # their matching blocks over the number of characters of both, the +ratio+ of Python's
    # <tt>difflib.SequenceMatcher</tt> (Ratcliff and Obershelp: the longest common block, then the
    # same to its left and to its right).
    def self.similarity(a, b)
      a = a.chars
      b = b.chars
      return 1.0 if a.empty? && b.empty?

      positions = Hash.new { |hash, char| hash[char] = [] }
      b.each_with_index { |char, j| positions[char] << j }
      matched = 0
      ranges = [[0, a.length, 0, b.length]]
      until ranges.empty?
        alo, ahi, blo, bhi = ranges.pop
        i, j, size = longest_match(a, positions, alo, ahi, blo, bhi)
        next if size.zero?

        matched += size
        ranges << [alo, i, blo, j] if alo < i && blo < j
        ranges << [i + size, ahi, j + size, bhi] if i + size < ahi && j + size < bhi
      end
      2.0 * matched / (a.length + b.length)
    end

    # The longest block <tt>a[i, size] == b[j, size]</tt> within the given ranges, the one that
    # starts earliest in +a+ and, of those, earliest in +b+.
    def self.longest_match(a, positions, alo, ahi, blo, bhi)
      best = [alo, blo, 0]
      lengths = {}
      (alo...ahi).each do |i|
        current = {}
        (positions.fetch(a[i], nil) || []).each do |j|
          next if j < blo
          break if j >= bhi

          size = current[j] = lengths.fetch(j - 1, 0) + 1
          best = [i - size + 1, j - size + 1, size] if size > best[2]
        end
        lengths = current
      end
      best
    end
  end
end
