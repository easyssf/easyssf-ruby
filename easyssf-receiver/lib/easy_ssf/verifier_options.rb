# frozen_string_literal: true

module EasySsf
  # How a JwtVerifier verifies SETs; the Java setters. Read for every SET. Start from
  # EasySsf.default_verifier_options and replace what differs with +with+:
  #
  #   options = EasySsf.default_verifier_options.with(expected_audiences: ["https://app.example"])
  #
  # +expected_audiences+:: the audiences a SET must be addressed to; it has to be addressed to at
  #                        least one of them. Any audience is accepted while this is empty and no
  #                        provider is set.
  # +expected_audiences_provider+:: supplies the audiences instead of +expected_audiences+,
  #                                 consulted for every SET: anything that responds to +call+,
  #                                 takes no argument and returns the audiences (the
  #                                 +ExpectedAudiencesProvider+ of the Python port), for example
  #                                 the audience of a stream once it is registered. Any audience
  #                                 is accepted while it returns none. It raises a
  #                                 TransmitterUnavailableError while the audiences are not known
  #                                 yet (the stream is not registered), so that the SET is
  #                                 delivered again later, or a RejectedError for SETs that cannot
  #                                 be checked at all.
  # +accepted_algorithms+:: the JWS algorithms SETs may be signed with, the
  #                         DEFAULT_ACCEPTED_ALGORITHMS by default; only the SUPPORTED_ALGORITHMS
  #                         are allowed. +ES256+, on a 256-bit elliptic curve, is accepted when
  #                         listed, with a warning.
  # +min_rsa_key_size+:: the minimum size of RSA signing keys in bits, 0 to accept any. 2048 by
  #                      default; neither SSF 1.0 nor the CAEP Interoperability Profile prescribes
  #                      a size, set 3072 where the transmitter signs with such a key.
  # +require_type_header+:: whether a SET must have a +typ+ header of <tt>secevent+jwt</tt>
  #                         (RFC 8417, section 2.3).
  # +subject_compatibility+:: how strictly the subject of a SET is validated, a
  #                           SubjectCompatibilityMode or its name: +STRICT+ requires the
  #                           top-level +sub_id+ claim of SSF 1.0, +LEGACY+ accepts SETs of
  #                           transmitters following earlier drafts, which put the subject into
  #                           the event payload.
  # +clock_skew+:: how far in the future a SET may be issued according to the local clock, in
  #                seconds; a minute by default.
  # +clock+:: the clock +iat+ is checked against, the system clock by default.
  # +policies+:: what is demanded of a SET beyond its validity, each a SetPolicy, asked in order
  #              once the signature and the claims are verified; JwtVerifier#add_policy adds one
  #              later.
  # +logger+:: where the verifier warns about accepted algorithms that are being deprecated;
  #            EasySsf.logger by default.
  VerifierOptions = Data.define(
    :expected_audiences, :expected_audiences_provider, :accepted_algorithms, :min_rsa_key_size,
    :require_type_header, :subject_compatibility, :clock_skew, :clock, :logger, :policies
  ) do
    def initialize(expected_audiences: [], expected_audiences_provider: nil,
                   accepted_algorithms: DEFAULT_ACCEPTED_ALGORITHMS, min_rsa_key_size: 2048,
                   require_type_header: true, subject_compatibility: SubjectCompatibilityMode::STRICT,
                   clock_skew: 60, clock: SYSTEM_CLOCK, logger: nil, policies: [])
      super(
        expected_audiences: Array(expected_audiences).dup.freeze,
        expected_audiences_provider: expected_audiences_provider,
        accepted_algorithms: Array(accepted_algorithms).dup.freeze,
        min_rsa_key_size: min_rsa_key_size,
        require_type_header: require_type_header,
        subject_compatibility: SubjectCompatibilityMode.of(subject_compatibility),
        clock_skew: clock_skew,
        clock: clock,
        logger: logger,
        policies: Array(policies).dup.freeze
      )
    end
  end

  # The defaults: the DEFAULT_ACCEPTED_ALGORITHMS, 2048 bit keys, +typ+ required, strict subjects, one minute of skew.
  def self.default_verifier_options
    VerifierOptions.new
  end
end
