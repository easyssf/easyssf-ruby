# frozen_string_literal: true

module EasySsf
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
end
