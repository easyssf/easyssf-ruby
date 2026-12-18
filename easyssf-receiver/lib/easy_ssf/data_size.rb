# frozen_string_literal: true

# The units of the configuration: data sizes (DataSize, EasySsf.parse_data_size) and durations
# (EasySsf.parse_duration, EasySsf.format_duration), which are plain Integers and Numerics and so
# have no class of their own to live with.
module EasySsf
  # A number of bytes, bound from <tt>"4MB"</tt> or <tt>"512KB"</tt> as Spring's +DataSize+ and the
  # Go port's +ByteSize+ read it. The values themselves are plain Integers; this module reads and
  # prints them, see EasySsf.parse_data_size and EasySsf.format_data_size.
  module DataSize
    # The units and the power of two each stands for, the largest first. Binary multiples.
    UNITS = [["TB", 40], ["GB", 30], ["MB", 20], ["KB", 10], ["B", 0]].each(&:freeze).freeze
    # The largest data size, the one of the other ports (a signed 64 bit number of bytes).
    MAX = (1 << 63) - 1

    # A data size as Spring's +DataSize+ reads it: <tt>"4MB"</tt>, <tt>"512KB"</tt>,
    # <tt>"1048576B"</tt> or a bare number of bytes, as text or as an Integer. The units +B+, +KB+,
    # +MB+, +GB+ and +TB+ are binary multiples and case-insensitive.
    #
    # Raises ArgumentError for anything else, a negative size, a fraction, +true+ and +nil+ included.
    def self.parse(value)
      case value
      when Integer
        return value if value.between?(0, MAX)
      when String
        text = value.strip.upcase
        unit, shift = UNITS.find { |name, _| text.end_with?(name) }
        number = unit.nil? ? text : text[0, text.length - unit.length].strip
        shift ||= 0
        return number.to_i << shift if number.match?(/\A[0-9]+\z/) && number.to_i <= MAX >> shift
      end
      raise ArgumentError, "not a data size such as \"4MB\": #{value.inspect}"
    end

    # A data size in the largest unit it is a whole multiple of: <tt>"4MB"</tt>, <tt>"1536B"</tt>,
    # what parse reads back.
    def self.format(size)
      UNITS[0...-1].each do |unit, shift|
        return "#{size >> shift}#{unit}" if size != 0 && (size % (1 << shift)).zero?
      end
      "#{size}B"
    end
  end

  # Private helpers of the receiver, not API.
  module Internal
    # The units of a duration in seconds, exact.
    DURATION_UNITS = {
      "ns" => Rational(1, 1_000_000_000),
      "us" => Rational(1, 1_000_000),
      "µs" => Rational(1, 1_000_000),
      "μs" => Rational(1, 1_000_000),
      "ms" => Rational(1, 1000),
      "s" => Rational(1),
      "m" => Rational(60),
      "h" => Rational(3600)
    }.freeze

    DURATION_NUMBER = /[0-9]+(?:\.[0-9]*)?|\.[0-9]+/

    DURATION_PART = /\G(#{DURATION_NUMBER})(ns|us|µs|μs|ms|s|m|h)/

    DURATION_SECONDS = /\A(?:#{DURATION_NUMBER})\z/

    # The number as a Rational: "1.", ".5" and "1.5" are what Go reads.
    def self.duration_number(text)
      text = "0#{text}" if text.start_with?(".")
      text = "#{text}0" if text.end_with?(".")
      Rational(text)
    end

    # Seconds as an Integer where they are whole, as a Float otherwise.
    def self.seconds(rational)
      rational.denominator == 1 ? rational.numerator : rational.to_f
    end
  end

  class << self
    # A duration in seconds as Go's <tt>time.ParseDuration</tt> reads it (<tt>"30s"</tt>,
    # <tt>"1h30m"</tt>, <tt>"250ms"</tt>, <tt>"-1.5h"</tt>; the units +ns+, +us+, +ms+, +s+, +m+
    # and +h+), a bare number of seconds as text, or a number of seconds as is. Whole seconds are
    # an Integer (<tt>parse_duration("24h") == 86_400</tt>), fractions a Float
    # (<tt>parse_duration("250ms") == 0.25</tt>).
    #
    # Raises ArgumentError for anything else, +true+, +nil+ and a number that is not finite
    # included.
    def parse_duration(value)
      case value
      when Integer then return value
      when Float, Rational
        return value.is_a?(Float) ? value : Internal.seconds(value) if value.finite?
      when String
        seconds = duration_seconds(value)
        return Internal.seconds(seconds) unless seconds.nil?
      end
      raise ArgumentError, "not a duration: #{value.inspect}"
    end

    # A duration (a number of seconds) as Go's <tt>time.Duration</tt> prints it: <tt>"0s"</tt>,
    # <tt>"1m30s"</tt>, <tt>"1h0m0s"</tt>, <tt>"250ms"</tt>; what parse_duration reads back.
    def format_duration(duration)
      return "0s" if duration.zero?

      sign = duration.negative? ? "-" : ""
      total = duration.abs
      return sign + format_fraction_of_second(total) if total < 1

      hours, rest = total.divmod(3600)
      minutes, seconds = rest.divmod(60)
      seconds_text = seconds == seconds.to_i ? seconds.to_i.to_s : format("%.6f", seconds).sub(/\.?0+\z/, "")
      if hours.nonzero?
        "#{sign}#{hours.to_i}h#{minutes.to_i}m#{seconds_text}s"
      elsif minutes.nonzero?
        "#{sign}#{minutes.to_i}m#{seconds_text}s"
      else
        "#{sign}#{seconds_text}s"
      end
    end

    # A data size in bytes, see DataSize.parse: <tt>parse_data_size("4MB") == 4 << 20</tt>.
    #
    # Raises ArgumentError for what is not a data size.
    def parse_data_size(value)
      DataSize.parse(value)
    end

    # A data size in the largest unit it is a whole multiple of, see DataSize.format.
    def format_data_size(size)
      DataSize.format(size)
    end

    # Whether a table prefix consists of letters, digits, +_+ and <tt>.</tt> only.
    def valid_table_prefix?(prefix)
      prefix.is_a?(String) && prefix.match?(/\A[A-Za-z0-9_.]*\z/)
    end

    private

    # The seconds a text stands for as a Rational, +nil+ if it is not a duration.
    def duration_seconds(value)
      text = value.strip
      sign = 1
      if text.start_with?("-", "+")
        sign = -1 if text.start_with?("-")
        text = text[1..]
      end
      return nil if text.empty?
      return sign * Internal.duration_number(text) if text.match?(Internal::DURATION_SECONDS)

      seconds = Rational(0)
      position = 0
      while position < text.length
        part = Internal::DURATION_PART.match(text, position)
        return nil if part.nil?

        seconds += Internal.duration_number(part[1]) * Internal::DURATION_UNITS.fetch(part[2])
        position = part.end(0)
      end
      sign * seconds
    end

    # A duration below one second in the largest of +ms+, +us+ and +ns+ it is a whole multiple of.
    def format_fraction_of_second(total)
      nanos = (total * 1_000_000_000).round
      return "#{nanos / 1_000_000}ms" if nanos.positive? && (nanos % 1_000_000).zero?
      return "#{nanos / 1000}us" if nanos.positive? && (nanos % 1000).zero?

      "#{nanos}ns"
    end
  end
end
