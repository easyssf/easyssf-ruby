# frozen_string_literal: true

require "json"
require "jwt"

require_relative "errors"
require_relative "jwks"

# Verification of Security Event Tokens: the Verifier protocol, JwtVerifier that checks the
# signature of a SET against the transmitter's JWK Set and applies every claim rule of RFC 8417
# and the SSF profile with the error codes of RFC 8935, and IssuerRoutingVerifier for several
# transmitters. The port of +receiver/set.go+ and of +verifier.py+ of the Python port.
#
# The jwt gem checks the signature only. The compact serialization is taken apart here first, so
# that +typ+, +alg+ and +kid+ failures carry our error codes, then
# <tt>JWT::EncodedToken#verify_signature!</tt> is restricted to the one algorithm the header
# names and given the one key selected from the JWK Set. Every claim rule is applied in
# JwtVerifier: a SET has no +exp+ (RFC 8417, section 2.2), and a JWT library's claim validation
# would reject every SET.
module EasySsf
  # The maximum size of a SET in bytes. An endpoint does not need to read more than one byte
  # beyond it.
  MAX_SET_SIZE = 256 * 1024

  # The +typ+ of a SET (RFC 8417, section 2.3); EasySsf::Signing::SECEVENT_JWT_TYPE where the
  # signing half of the core is loaded.
  SECEVENT_JWT_TYPE = "secevent+jwt"

  # The asymmetric signature algorithms SETs may be signed with: the RSA, RSA-PSS and ECDSA
  # algorithms of RFC 7518, section 3.
  #
  # Unlike the Python port this list has no +EdDSA+ and no +Ed25519+ (RFC 8037, RFC 9864): the
  # jwt gem needs an extension gem for Ed25519 and EasySsf.parse_jwk_set skips +OKP+ keys, so
  # such a SET could never be verified. It is treated as any other algorithm that is not
  # supported: a JwtVerifier refuses to be configured with it (ArgumentError), and a SET that
  # names it is rejected as +invalid_key+, signed with an algorithm that is not accepted.
  SUPPORTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze

  # Verifies an encoded Security Event Token (RFC 8417): its signature and claims, in JWS compact
  # serialization. A duck type: anything that responds to +verify+. It is used by several threads
  # at once.
  module Verifier
    # The verified SET, an EventToken.
    #
    # Raises RejectedError if the SET is invalid, with the error code of RFC 8935, and
    # TransmitterUnavailableError if the keys could not be obtained.
    def verify(encoded_set)
      raise NotImplementedError, "#{self.class} does not implement verify(#{encoded_set.class})"
    end
  end

  # The algorithm with the given JWS name if it is one of the SUPPORTED_ALGORITHMS, +nil+
  # otherwise; surrounding whitespace is ignored.
  def self.supported_algorithm(name)
    name = name.to_s.strip
    SUPPORTED_ALGORITHMS.find { |algorithm| algorithm == name }
  end

  # The size of an RSA key in bits, 0 for other key types. +key+ is a Jwk or an OpenSSL::PKey.
  def self.rsa_key_bits(key)
    return key.rsa_key_bits if key.is_a?(Jwk)

    key.is_a?(OpenSSL::PKey::RSA) ? key.n.num_bits : 0
  end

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
  # +accepted_algorithms+:: the JWS algorithms SETs may be signed with, +RS256+ by default; only
  #                         the SUPPORTED_ALGORITHMS are allowed.
  # +min_rsa_key_size+:: the minimum size of RSA signing keys in bits, 0 to accept any. 2048 by
  #                      default.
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
  VerifierOptions = Data.define(
    :expected_audiences, :expected_audiences_provider, :accepted_algorithms, :min_rsa_key_size,
    :require_type_header, :subject_compatibility, :clock_skew, :clock
  ) do
    def initialize(expected_audiences: [], expected_audiences_provider: nil, accepted_algorithms: ["RS256"],
                   min_rsa_key_size: 2048, require_type_header: true,
                   subject_compatibility: SubjectCompatibilityMode::STRICT, clock_skew: 60, clock: SYSTEM_CLOCK)
      super(
        expected_audiences: Array(expected_audiences).dup.freeze,
        expected_audiences_provider: expected_audiences_provider,
        accepted_algorithms: Array(accepted_algorithms).dup.freeze,
        min_rsa_key_size: min_rsa_key_size,
        require_type_header: require_type_header,
        subject_compatibility: SubjectCompatibilityMode.of(subject_compatibility),
        clock_skew: clock_skew,
        clock: clock
      )
    end
  end

  # The defaults: RS256, 2048 bit keys, +typ+ required, strict subjects, one minute of skew.
  def self.default_verifier_options
    VerifierOptions.new
  end

  # A Verifier that verifies SET signatures against the transmitter's JWK Set and validates the
  # claims required by RFC 8417 and the SSF profile (+NimbusSsfSetVerifier+ in Java,
  # +JwtSsfSetVerifier+ in .NET and Rust). Immutable and safe for concurrent use.
  class JwtVerifier
    include Verifier

    # The limits of joserfc as the Python port sets them, on the encoded segments: a SET may be
    # as large as MAX_SET_SIZE.
    JWS_HEADER_LIMIT = 8 * 1024
    JWS_SIGNATURE_LIMIT = 4 * 1024
    BASE64URL = /\A[A-Za-z0-9_-]*\z/
    # The ES algorithm of each curve (RFC 7518, section 3.4): an EC key signs with no other.
    ALGORITHM_BY_CURVE = { "P-256" => "ES256", "P-384" => "ES384", "P-521" => "ES512" }.freeze
    # Ed25519 under both of its names (RFC 8037, RFC 9864), for the message of the refusal.
    EDDSA_NAMES = %w[EdDSA Ed25519].freeze
    private_constant :JWS_HEADER_LIMIT, :JWS_SIGNATURE_LIMIT, :BASE64URL, :ALGORITHM_BY_CURVE, :EDDSA_NAMES

    # The issuer every SET must be issued by.
    attr_reader :issuer
    # Where the transmitter's keys come from, a JwkSetSource.
    attr_reader :keys
    # How SETs are verified, a VerifierOptions.
    attr_reader :options

    # +issuer+ is the issuer every SET must be issued by, +keys+ where the transmitter's keys
    # come from (a JwkSetSource), +options+ how SETs are verified (a VerifierOptions),
    # EasySsf.default_verifier_options if +nil+.
    #
    # Raises ArgumentError if <tt>options.accepted_algorithms</tt> is empty or names an algorithm
    # that is not one of the SUPPORTED_ALGORITHMS: a symmetric one, +none+, or +EdDSA+.
    def initialize(issuer, keys, options = nil)
      options ||= EasySsf.default_verifier_options
      raise ArgumentError, "accepted_algorithms must not be empty" if options.accepted_algorithms.empty?

      @accepted = options.accepted_algorithms.map do |algorithm|
        EasySsf.supported_algorithm(algorithm) or raise ArgumentError, unsupported(algorithm)
      end.freeze
      @issuer = issuer
      @keys = keys
      @options = options
      freeze
    end

    # Verifies the signature against the JWK Set and validates the claims. Returns the EventToken.
    #
    # Raises RejectedError if the SET is invalid, with the error code of RFC 8935, and
    # TransmitterUnavailableError if the keys could not be obtained.
    def verify(encoded_set)
      encoded_set = encoded_set.is_a?(String) ? encoded_set.b.strip : ""
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET is empty") if encoded_set.empty?

      parts = encoded_set.count(".") == 2 ? encoded_set.split(".", -1) : []
      if parts.length != 3 || parts[0].empty? || parts[1].empty?
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET is not a JWS in compact serialization")
      end
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET is not a signed JWT") if parts[2].empty?

      header = header_of(encoded_set, parts)
      # RFC 8417, section 2.3
      if @options.require_type_header && Claims.string_member(header, "typ")&.downcase != SECEVENT_JWT_TYPE
        raise RejectedError.new(
          ErrorCode::INVALID_REQUEST, "The SET must be typed with a typ header of #{SECEVENT_JWT_TYPE}"
        )
      end
      named = Claims.string_member(header, "alg")
      # none, the symmetric algorithms and EdDSA are not among the supported ones
      algorithm = EasySsf.supported_algorithm(named)
      if algorithm.nil? || !@accepted.include?(algorithm)
        raise RejectedError.new(
          ErrorCode::INVALID_KEY, "The SET is signed with the algorithm '#{named}', which is not accepted"
        )
      end
      key = select_key(Claims.string_member(header, "kid"), algorithm)
      check_header(header)
      verify_signature(encoded_set, parts[2], algorithm, key)
      begin
        claims = Claims.parse(decode(parts[1]).force_encoding(Encoding::UTF_8))
      rescue ArgumentError => e
        raise RejectedError.new(
          ErrorCode::INVALID_REQUEST, "The payload of the SET is not a JSON object: #{e.message}"
        )
      end
      validate_claims(claims)
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect}>"
    end

    private

    def unsupported(algorithm)
      if EDDSA_NAMES.include?(algorithm.to_s.strip)
        return "not a supported signature algorithm: #{algorithm} (Ed25519 is not supported by this port)"
      end

      "not an asymmetric signature algorithm: #{algorithm}"
    end

    def not_a_signed_jwt(reason)
      RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET is not a signed JWT: #{reason}")
    end

    # A segment of unpadded base64url (RFC 7515, section 2), strictly: no padding, no character
    # of the other alphabet, no bits beyond the last byte.
    #
    # Raises ArgumentError for anything else.
    def decode(segment)
      raise ArgumentError, "invalid base64url" unless BASE64URL.match?(segment) && segment.length % 4 != 1

      (segment.tr("-_", "+/") + ("=" * (-segment.length % 4))).unpack1("m0")
    end

    # The protected header: a JSON object with an +alg+ member.
    def header_of(encoded_set, parts)
      raise not_a_signed_jwt("it has characters that are not ASCII") unless encoded_set.ascii_only?

      limit = JWS_HEADER_LIMIT + MAX_SET_SIZE + JWS_SIGNATURE_LIMIT
      raise not_a_signed_jwt("Value size exceeds #{limit} bytes.") if encoded_set.bytesize > limit
      raise not_a_signed_jwt("Header size exceeds #{JWS_HEADER_LIMIT} bytes.") if parts[0].bytesize > JWS_HEADER_LIMIT
      if parts[2].bytesize > JWS_SIGNATURE_LIMIT
        raise not_a_signed_jwt("Signature of exceeds #{JWS_SIGNATURE_LIMIT} bytes.")
      end
      raise not_a_signed_jwt("Payload size exceeds #{MAX_SET_SIZE} bytes.") if parts[1].bytesize > MAX_SET_SIZE

      begin
        header = Claims.parse(decode(parts[0]).force_encoding(Encoding::UTF_8))
      rescue ArgumentError
        raise not_a_signed_jwt("Invalid header")
      end
      raise not_a_signed_jwt("Missing \"alg\" value in header") unless header.key?("alg")

      begin
        decode(parts[1])
      rescue ArgumentError
        raise not_a_signed_jwt("Invalid payload")
      end
      header
    end

    # What joserfc checks of the header once the key is selected: the types of the parameters
    # read here, and +crit+ (RFC 7515, section 4.1.11): a JWS with a critical extension that is
    # not understood must be rejected, and none is understood here. That includes the unencoded
    # payload of RFC 7797 (+b64+ of +false+), which joserfc supports and this port does not: the
    # payload of a SET is always read as base64url.
    def check_header(header)
      %w[alg kid typ cty].each do |name|
        next if !header.key?(name) || header[name].is_a?(String)

        raise not_a_signed_jwt("'#{name}' in header must be a str")
      end
      raise not_a_signed_jwt("Unsupported crit in header") if header.key?("crit")
      raise not_a_signed_jwt("Unsupported b64 in header") if header.key?("b64") && header["b64"] != true
    end

    def verify_signature(encoded_set, signature, algorithm, key)
      begin
        decode(signature)
      rescue ArgumentError
        raise RejectedError.new(ErrorCode::INVALID_KEY, "The signature of the SET is invalid")
      end
      begin
        JWT::EncodedToken.new(encoded_set, strict_base64url: true)
                         .verify_signature!(algorithm: algorithm, key: key.verify_key)
      rescue JWT::SignatureError
        # the signature does not verify, or the gem refuses the key for the algorithm
        raise RejectedError.new(ErrorCode::INVALID_KEY, "The signature of the SET is invalid")
      rescue JWT::DecodeError, OpenSSL::OpenSSLError, ArgumentError => e
        raise not_a_signed_jwt(e.message)
      end
    end

    def expected_audiences
      provider = @options.expected_audiences_provider
      provider.nil? ? @options.expected_audiences : Array(provider.call)
    end

    def select_key(kid, algorithm)
      key = matching(@keys.jwk_set(refresh: false), kid, algorithm)
      return key unless key.nil?

      unless kid.nil?
        # the transmitter may have rotated its keys since the JWK Set was fetched
        key = matching(@keys.jwk_set(refresh: true), kid, algorithm)
        return key unless key.nil?
      end
      raise RejectedError.new(ErrorCode::INVALID_KEY, "The SET is signed with an unknown key")
    end

    def matching(keys, kid, algorithm)
      candidates = keys.select do |key|
        next false if !kid.nil? && key.kid != kid
        next false if key.use == "enc"
        next false if !key.alg.nil? && key.alg != algorithm
        next false unless key_type_matches?(key, algorithm)

        bits = key.rsa_key_bits
        # checked here, before the jwt gem sees the key: the gem only warns about a short key
        next false if @options.min_rsa_key_size.positive? && bits.positive? && bits < @options.min_rsa_key_size

        true
      end
      # without a kid only an unambiguous JWK Set is usable
      return candidates.first if (!kid.nil? && !candidates.empty?) || (kid.nil? && candidates.length == 1)

      nil
    end

    # Whether the key can verify a signature of the algorithm: an RSA key those of the RS and PS
    # algorithms, an EC key the ES algorithm of its curve only (RFC 7518, section 3.4). The
    # Python port leaves the curve to joserfc, which fails with +invalid_request+; here a key on
    # another curve is no key for the SET, +invalid_key+.
    def key_type_matches?(key, algorithm)
      case key.kty
      when "RSA" then key.verify_key.is_a?(OpenSSL::PKey::RSA) && algorithm.start_with?("RS", "PS")
      when "EC" then key.verify_key.is_a?(OpenSSL::PKey::EC) && ALGORITHM_BY_CURVE[key.crv] == algorithm
      else false
      end
    end

    def validate_claims(claims)
      if claims["iss"] != @issuer
        raise RejectedError.new(ErrorCode::INVALID_ISSUER, "The SET was not issued by the expected transmitter")
      end

      expected = expected_audiences
      if claims.key?("aud") && !well_formed_audience?(claims["aud"])
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The aud claim of the SET is malformed")
      end
      if !expected.empty? && Claims.audiences(claims["aud"]).none? { |audience| expected.include?(audience) }
        raise RejectedError.new(ErrorCode::INVALID_AUDIENCE, "The SET is not addressed to this receiver")
      end
      if Claims.string_member(claims, "jti").nil?
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no jti claim")
      end

      issued_at = Claims.as_int(claims["iat"])
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no iat claim") if issued_at.nil?
      if issued_at > @options.clock.call.to_i + @options.clock_skew.to_i
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET was issued in the future")
      end
      if absent?(Claims.object_member(claims, "events"))
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no events claim")
      end
      if @options.subject_compatibility == SubjectCompatibilityMode::STRICT &&
         absent?(Claims.object_member(claims, "sub_id"))
        raise RejectedError.new(
          ErrorCode::INVALID_REQUEST,
          "The SET has no top-level sub_id claim, which SSF 1.0 requires (the subject compatibility mode " \
          "legacy accepts SETs of transmitters that put the subject into the event)"
        )
      end

      token = EventToken.from_claims(claims)
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET lacks jti, iss, iat or events") if token.nil?

      token
    end

    def absent?(object)
      object.nil? || object.empty?
    end

    def well_formed_audience?(aud)
      aud.is_a?(String) || (aud.is_a?(Array) && aud.all?(String))
    end
  end

  # The claims of a SET before it is verified, to decide how to verify it. Nothing read this way
  # is trusted. +nil+ if the SET cannot be parsed.
  def self.unverified_payload(encoded_set)
    return nil unless encoded_set.is_a?(String)

    parts = encoded_set.b.strip.split(".", -1)
    return nil if parts.length < 2

    Claims.parse(parts[1].tr("-_", "+/").unpack1("m").force_encoding(Encoding::UTF_8))
  rescue ArgumentError
    nil
  end

  # The +iss+ claim of a SET before it is verified, to decide how to verify it. Nothing read this
  # way is trusted. +nil+ if the SET cannot be parsed or has no issuer.
  def self.unverified_issuer(encoded_set)
    Claims.string_member(unverified_payload(encoded_set), "iss")
  end

  # A Verifier for the SETs of several transmitters: the +iss+ claim of a SET selects the
  # verifier of that transmitter, which then verifies the SET, including its issuer. A SET of an
  # unknown issuer is rejected.
  class IssuerRoutingVerifier
    include Verifier

    # +verifiers+ is the Verifier of each transmitter by its issuer (a Hash).
    def initialize(verifiers)
      @verifiers = verifiers.to_h.freeze
      freeze
    end

    # The issuers the verifier knows.
    def issuers
      @verifiers.keys
    end

    # Verifies the SET with the verifier of its issuer.
    #
    # Raises RejectedError with +invalid_issuer+ for a SET of an issuer that is not known, and
    # what the verifier of the issuer raises.
    def verify(encoded_set)
      issuer = EasySsf.unverified_issuer(encoded_set)
      verifier = issuer.nil? ? nil : @verifiers[issuer]
      if verifier.nil?
        raise RejectedError.new(ErrorCode::INVALID_ISSUER, "The SET was not issued by a known transmitter")
      end

      verifier.verify(encoded_set)
    end

    def inspect
      "#<#{self.class.name} issuers=#{@verifiers.keys.inspect}>"
    end
  end
end
