# frozen_string_literal: true

require "securerandom"

module EasySsf
  # A random, 128 bit, hex-encoded SET identifier.
  def self.new_jti
    SecureRandom.hex(16)
  end

  # Starts a SET of the issuer with a random +jti+ and +iat+ now, see SetBuilder.
  def self.new_set(issuer)
    SetBuilder.new(issuer)
  end

  # Assembles the claims of a Security Event Token (RFC 8417, section 2.2) for a transmitter or a
  # test: +iss+, +jti+, +iat+, +aud+, +sub_id+, +txn+ and +events+. The builder gives the claims; a
  # signer such as EasySsf::Signing::Signer turns them into a SET.
  #
  #   claims = EasySsf.new_set("https://idp.example")
  #     .audience("https://app.example")
  #     .subject(EasySsf::Subjects.email("alice@example.com"))
  #     .event("CaepSessionRevoked", { "event_timestamp" => 1_700_000_000 })
  #     .claims
  class SetBuilder
    def initialize(issuer)
      @claims = { "iss" => issuer, "jti" => EasySsf.new_jti, "iat" => Time.now.to_i }
      @events = {}
      @errors = []
    end

    # Sets the identifier of the SET instead of the random one.
    def jti(jti)
      @claims["jti"] = jti
      self
    end

    # Sets +iat+, a Time or seconds since the epoch, instead of now.
    def issued_at(issued_at)
      @claims["iat"] = issued_at.is_a?(Time) ? issued_at.to_i : issued_at
      self
    end

    # Sets +aud+: one string for one audience, an array for several, as RFC 8417, section 2.2
    # allows both; none removes the claim.
    def audience(*audience)
      audience = audience.flatten
      case audience.length
      when 0 then @claims.delete("aud")
      when 1 then @claims["aud"] = audience.first
      else @claims["aud"] = audience
      end
      self
    end

    # Sets +sub_id+, a subject identifier or complex subject built with EasySsf::Subjects; +nil+
    # removes it.
    def subject(subject)
      set("sub_id", subject)
    end

    # Sets the transaction identifier (RFC 8417, section 2.2); +nil+ or <tt>""</tt> removes it.
    def txn(txn)
      set("txn", txn.nil? || txn.empty? ? nil : txn)
    end

    # Adds an event: +event_type+ is an alias such as +CaepSessionRevoked+ or an event type URI,
    # +payload+ its claims (an empty object if +nil+).
    #
    # A SET with several events is allowed by RFC 8417 but SSF 1.0, section 6, has a transmitter
    # send one event per SET.
    def event(event_type, payload = nil)
      if event_type.nil? || event_type.to_s.empty?
        @errors << "event type must not be empty"
        return self
      end
      @events[EventTypes.resolve(event_type)] = payload || {}
      self
    end

    # Sets any other claim, for example the ones of a profile; +nil+ removes it. The events are
    # set with #event.
    def claim(name, value)
      set(name.to_s, value)
    end

    # The claims of the SET, a copy.
    #
    # Raises ArgumentError if +iss+, +jti+ or +iat+ is missing or no event was added: a SET must
    # have an +events+ claim with at least one member (RFC 8417, section 2.2).
    def claims
      raise ArgumentError, @errors.join("; ") unless @errors.empty?

      missing = %w[iss jti iat].select { |name| @claims[name].nil? || @claims[name] == "" }
      raise ArgumentError, "SET lacks #{missing.inspect}" unless missing.empty?
      raise ArgumentError, "SET has no event" if @events.empty?

      claims = @claims.dup
      claims["events"] = @events.transform_values(&:dup)
      claims
    end

    private

    def set(name, value)
      if value.nil?
        @claims.delete(name)
      else
        @claims[name] = value
      end
      self
    end
  end
end
