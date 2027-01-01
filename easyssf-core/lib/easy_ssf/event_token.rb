# frozen_string_literal: true

module EasySsf
  # A verified Security Event Token (SET, RFC 8417) with the SSF profile claims. Immutable, at
  # any depth: the claims are copied when the token is built and the copy is frozen with every
  # Hash, Array and String in it, so that a handler cannot change what the next handler, the
  # de-duplication or the acknowledgement of the SET sees (<tt>token.jti.upcase!</tt> raises a
  # FrozenError). The claims the token was built from stay as they were.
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
    # All claims of the SET as received; a frozen copy.
    attr_reader :claims
    # The issuer and the +jti+ as a pair, <tt>[issuer, jti]</tt> (a frozen Array): what
    # #idempotency_key joins, for a store that keys its entries in memory. Two SETs have the same
    # pair only if they have the same issuer and the same +jti+, which the joined text cannot
    # promise, see #idempotency_key.
    attr_reader :identity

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

    # Reads a SET from its claims, for code that made them or verified them: +iat+ from the
    # NumericDate, +aud+ from a String or an Array. It verifies nothing.
    #
    # Raises ArgumentError if the claims have no +iss+, +jti+, +iat+ or event (RFC 8417, section
    # 2.2), with the claim that is missing.
    def self.parse(claims)
      %w[iss jti].each do |name|
        raise ArgumentError, "the SET has no #{name}" if Claims.string_member(claims, name).nil?
      end
      raise ArgumentError, "the SET has no iat" if !claims.is_a?(Hash) || Claims.as_int(claims["iat"]).nil?

      events = Claims.object_member(claims, "events")
      raise ArgumentError, "the SET has no events" if events.nil? || events.empty?

      from_claims(claims)
    end

    def initialize(jti:, iss:, iat:, events:, claims:, aud: [], subject_id: nil, txn: nil)
      @jti = Internal.frozen_copy(jti)
      @issuer = Internal.frozen_copy(iss)
      @issued_at_seconds = iat
      # the members that are part of the claims are taken from their frozen copy, not copied again
      @claims = Internal.frozen_copy(claims)
      @audience = Internal.frozen_copy(aud)
      @events = part_of_claims("events", events)
      @subject_id = part_of_claims("sub_id", subject_id)
      @txn = Internal.frozen_copy(txn)
      @identity = [@issuer, @jti].freeze
      @idempotency_key = "#{@issuer}::#{@jti}".freeze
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
    #
    # The text is the issuer and the +jti+ joined with <tt>::</tt>, as in the other easyssf
    # libraries, so that a key written by one of them is found by another. It is not a pair: the
    # issuer <tt>https://idp.example/a</tt> with the +jti+ <tt>b::c</tt> gives the same text as the
    # issuer <tt>https://idp.example/a::b</tt> with the +jti+ <tt>c</tt>. Both issuers would have
    # to be transmitters of the receiver for that to matter; where it may, key by #identity or by
    # #issuer and #jti in two columns.
    attr_reader :idempotency_key

    def inspect
      "#<#{self.class.name} iss=#{@issuer.inspect} jti=#{@jti.inspect} events=#{@events.keys.inspect}>"
    end

    private

    # The member of the claims if it is the value given, so that it is not copied twice; its own
    # frozen copy otherwise. Compared with +eql?+, which tells 1 from 1.0 at any depth where +==+
    # does not: a value that differs in the type of a number only is kept as it was given.
    def part_of_claims(name, value)
      member = @claims.is_a?(Hash) ? @claims[name] : nil
      member.eql?(value) ? member : Internal.frozen_copy(value)
    end
  end
end
