# frozen_string_literal: true

module EasySsf
  # How SETs are verified.
  class SetValidationConfig < Internal::ConfigSection
    # The JWS algorithms accepted; +RS256+ while empty.
    setting :accepted_algorithms, :strings
    # The minimum RSA key size in bits, 0 for any.
    setting :min_rsa_key_size, :integer, 2048
    # Requires the +typ+ header of <tt>secevent+jwt</tt>.
    setting :require_type_header, :boolean, true
    # +strict+ (the default) or +legacy+; a SubjectCompatibilityMode is accepted as well.
    setting :subject_compatibility, :string, "strict"
    # How far in the future a SET may be issued, in seconds; a minute by default.
    setting :clock_skew, :duration, 60
    # Accepts SETs the transmitter issued for other receivers as well.
    setting :allow_any_audience, :boolean, false
  end
end
