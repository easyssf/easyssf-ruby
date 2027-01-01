# frozen_string_literal: true

module EasySsf
  # How SETs are verified.
  class SetValidationConfig < Internal::ConfigSection
    # The JWS algorithms accepted; +RS256+, +RS384+, +RS512+, +PS256+, +PS384+, +PS512+, +ES384+
    # and +ES512+ while empty (DEFAULT_ACCEPTED_ALGORITHMS). +ES256+, on a 256-bit elliptic curve,
    # is being deprecated and accepted only when listed here, with a warning.
    setting :accepted_algorithms, :strings
    # The minimum RSA key size in bits, 0 for any; 3072 where the transmitter signs with such a key.
    setting :min_rsa_key_size, :integer, 2048
    # Requires the +typ+ header of <tt>secevent+jwt</tt>.
    setting :require_type_header, :boolean, true
    # +strict+ (the default) or +legacy+; a SubjectCompatibilityMode is accepted as well.
    setting :subject_compatibility, :string, "strict"
    # How far in the future a SET may be issued, in seconds; a minute by default.
    setting :clock_skew, :duration, 60
    # Accepts SETs the transmitter issued for other receivers as well.
    setting :allow_any_audience, :boolean, false
    # How long ago a SET may have been issued (+iat+) whose events +event_max_age+ says nothing
    # of, in seconds; 0, the default, for any age. RFC 8417 does not limit the age of a SET, and
    # a transmitter delivers one again with the +iat+ it had: a limit has to be longer than the
    # transmitter keeps trying. No clock skew is added.
    setting :max_age, :duration, 0
    # How old a SET with an event may be, in seconds, by event type (alias or URI), by what the
    # URIs of some event types start with (a name that ends with <tt>/</tt> or <tt>:</tt>) or by
    # event family (+caep+, +risc+, +scim+, +wise+, +ssf+). An event type comes before a
    # namespace, the longest first, that before its family, and that before +max_age+; of several
    # events in a SET the shortest age holds. A name that is none of these fails the start.
    setting :event_max_age, :duration_map
  end
end
