# frozen_string_literal: true

require "json"

module EasySsf
  # JSON claims as decoded by +JSON.parse+ and the lenient accessors that read them.
  #
  # The claims of a SET, an event payload, a subject identifier and a stream configuration are all
  # plain JSON objects: a Hash with String keys, numbers as Integer or Float, nested objects as
  # Hashes of the same shape. Nothing here raises for input that does not fit: an accessor returns
  # +nil+ or an empty Array, and the verifier applies the rules that produce error codes.
  module Claims
    # Raised by Claims.parse for data that is not a JSON object.
    class ParseError < ArgumentError; end

    MILLISECONDS_THRESHOLD = 100_000_000_000
    private_constant :MILLISECONDS_THRESHOLD

    BLANK = /\A[[:space:]]*\z/
    private_constant :BLANK

    module_function

    # The member with the given name if it is a non-blank String, +nil+ otherwise.
    def string_member(obj, name)
      return nil unless obj.is_a?(Hash)

      value = obj[name]
      value.is_a?(String) && !blank?(value) ? value : nil
    end

    # Whether the value is +nil+ or a String of nothing but whitespace.
    def blank?(value)
      value.nil? || (value.is_a?(String) && BLANK.match?(value))
    end

    # Whether the value is a JSON object (a Hash).
    def object?(value)
      value.is_a?(Hash)
    end

    # The member with the given name if it is a JSON object, +nil+ otherwise.
    def object_member(obj, name)
      return nil unless obj.is_a?(Hash)

      value = obj[name]
      value.is_a?(Hash) ? value : nil
    end

    # A JSON number as an Integer, +nil+ if the value is not a finite number. +true+ is not +1+.
    def as_int(value)
      case value
      when Integer then value
      when Float then value.finite? ? value.to_i : nil
      end
    end

    # A JSON array of strings; other values give an empty Array, non-string elements are skipped.
    def strings(value)
      return [] unless value.is_a?(Array)

      value.grep(String)
    end

    # An +aud+ claim as an Array: a String as an Array of one, an array of its strings, empty otherwise.
    def audiences(aud)
      case aud
      when String then [aud]
      when Array then strings(aud)
      else []
      end
    end

    # An +event_timestamp+ claim of an event payload as a point in time (a Time in UTC).
    #
    # CAEP 1.0 (section 2) and RISC 1.0 (section 2.7) define it as a JSON number of seconds since
    # the epoch; a value that is clearly milliseconds is read as such, as some transmitters send
    # milliseconds. +nil+ if the value is not a number.
    def event_timestamp(value)
      number = as_int(value)
      return nil if number.nil?

      number /= 1000 if number > MILLISECONDS_THRESHOLD
      Time.at(number).utc
    end

    # Decodes a JSON object.
    #
    # Raises ParseError (an ArgumentError) if the data is not a JSON object.
    def parse(data)
      decoded = JSON.parse(data)
      raise ParseError, "expected a JSON object" unless decoded.is_a?(Hash)

      decoded
    rescue JSON::ParserError, EncodingError, TypeError => e
      raise ParseError, "expected a JSON object: #{e.message}"
    end
  end

  # Helpers shared by the files of the library. Not API.
  module Internal
    module_function

    # A JSON value as its compact text, with the member names sorted as Go's +json.Marshal+ does,
    # so that the ports render the same text.
    def json_text(value)
      JSON.generate(sort_members(value))
    end

    # A copy of a JSON value that nothing can change: Hashes, Arrays and Strings are copied and
    # frozen at any depth, the value given stays as it is. What is frozen already is not copied.
    def frozen_copy(value)
      case value
      when Hash
        return value if deeply_frozen?(value)

        value.to_h { |name, member| [frozen_copy(name), frozen_copy(member)] }.freeze
      when Array
        return value if deeply_frozen?(value)

        value.map { |element| frozen_copy(element) }.freeze
      when String then value.frozen? ? value : value.dup.freeze
      else value
      end
    end

    # Whether nothing can change the JSON value, at any depth.
    def deeply_frozen?(value)
      case value
      when Hash then value.frozen? && value.all? { |name, member| name.frozen? && deeply_frozen?(member) }
      when Array then value.frozen? && value.all? { |element| deeply_frozen?(element) }
      else value.frozen?
      end
    end

    # A JSON value with the members of its objects sorted by name, at any depth.
    def sort_members(value)
      case value
      when Hash then value.sort_by { |name, _| name.to_s }.to_h { |name, member| [name, sort_members(member)] }
      when Array then value.map { |element| sort_members(element) }
      else value
      end
    end

    # A copy of a JSON value that shares no Hash, Array or String with the original.
    def deep_copy(value)
      case value
      when Hash then value.to_h { |name, member| [deep_copy(name), deep_copy(member)] }
      when Array then value.map { |element| deep_copy(element) }
      when String then value.frozen? ? value : value.dup
      else value
      end
    end
  end
end
