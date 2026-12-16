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

  # A verified Security Event Token (SET, RFC 8417) with the SSF profile claims. Immutable.
  class EventToken
    # The +jti+ claim, the identifier of the SET, unique per issuer.
    attr_reader :jti
    # The +iss+ claim, the issuer of the SET (the transmitter).
    attr_reader :issuer
    # The +iat+ claim, seconds since the epoch.
    attr_reader :issued_at_seconds
    # The +aud+ claim, a single value as an Array of one, empty if the claim was absent.
    attr_reader :audience
    # The +events+ claim: event payloads keyed by event type URI.
    attr_reader :events
    # The top-level +sub_id+ claim SSF 1.0 requires, +nil+ if absent or empty.
    attr_reader :subject_id
    # The +txn+ claim, the transaction identifier that groups SETs (RFC 8417, section 2.2), +nil+
    # if absent.
    attr_reader :txn
    # All claims of the SET as received. Do not modify them.
    attr_reader :claims

    # Builds a token from decoded claims.
    #
    # Lenient: +nil+ if the claims lack a non-blank +jti+, a string +iss+, a numeric +iat+ or a
    # non-empty +events+ object (RFC 8417, section 2.2). The verifier applies the rules that
    # produce error codes; this only shapes the result.
    def self.from_claims(claims)
      return nil unless claims.is_a?(Hash)

      jti = Claims.string_member(claims, "jti")
      iss = claims["iss"]
      iat = Claims.as_int(claims["iat"])
      events = Claims.object_member(claims, "events")
      return nil if jti.nil? || !iss.is_a?(String) || iat.nil? || events.nil? || events.empty?

      subject_id = Claims.object_member(claims, "sub_id")
      txn = claims["txn"]
      new(
        jti: jti,
        iss: iss,
        iat: iat,
        aud: Claims.audiences(claims["aud"]),
        events: events,
        subject_id: subject_id.nil? || subject_id.empty? ? nil : subject_id,
        txn: txn.is_a?(String) && !txn.empty? ? txn : nil,
        claims: claims
      )
    end

    def initialize(jti:, iss:, iat:, events:, claims:, aud: [], subject_id: nil, txn: nil)
      @jti = jti
      @issuer = iss
      @issued_at_seconds = iat
      @audience = aud
      @events = events
      @subject_id = subject_id
      @txn = txn
      @claims = claims
      freeze
    end

    # The +iat+ claim as a point in time (a Time in UTC).
    def issued_at
      Time.at(@issued_at_seconds).utc
    end

    # The key that identifies this SET across deliveries: the issuer and the +jti+, which is only
    # unique per issuer (RFC 8417, section 2.2).
    #
    # A handler that has side effects outside the receiver's stores uses it to make them
    # idempotent, because a SET may be handled more than once: after a handler failed, or on
    # another instance after the one that handled it died before recording the success.
    def idempotency_key
      "#{@issuer}::#{@jti}"
    end

    def inspect
      "#<#{self.class.name} iss=#{@issuer.inspect} jti=#{@jti.inspect} events=#{@events.keys.inspect}>"
    end
  end

  # Which convention for the subject of a SET a peer follows.
  #
  # SSF 1.0 requires a top-level +sub_id+ claim in every SET, including those of the CAEP and RISC
  # event types defined before it; earlier drafts put the subject into the event payload instead.
  # A receiver validates by it, a transmitter would emit by it. +to_s+ is the name used in
  # configuration: +strict+ or +legacy+.
  class SubjectCompatibilityMode < Enum
    # SSF 1.0: a SET without a top-level +sub_id+ is rejected as +invalid_request+. The default.
    STRICT = value("strict")
    # Makes the top-level +sub_id+ optional, for transmitters that follow earlier drafts; the
    # event context then reads the +subject+ member of the event payload.
    LEGACY = value("legacy")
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
