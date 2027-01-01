# frozen_string_literal: true

require "json"
require "jwt"

module EasySsf
  # A Verifier that verifies SET signatures against the transmitter's JWK Set and validates the
  # claims required by RFC 8417 and the SSF profile (+NimbusSsfSetVerifier+ in Java,
  # +JwtSsfSetVerifier+ in .NET and Rust). Immutable and safe for concurrent use.
  class JwtVerifier
    include Verifier
    include KnowsIssuer

    # The limits of joserfc as the Python port sets them, on the encoded segments: a SET may be
    # as large as MAX_SET_SIZE.
    JWS_HEADER_LIMIT = 8 * 1024
    JWS_SIGNATURE_LIMIT = 4 * 1024
    BASE64URL = /\A[A-Za-z0-9_-]*\z/
    # The ES algorithm of each curve (RFC 7518, section 3.4): an EC key signs with no other.
    ALGORITHM_BY_CURVE = { "P-256" => "ES256", "P-384" => "ES384", "P-521" => "ES512" }.freeze
    # Ed25519 under both of its names (RFC 8037, RFC 9864), for the message of the refusal.
    EDDSA_NAMES = %w[EdDSA Ed25519].freeze
    # draft-jones-jose-update-alg-recommendations-00, section 3: deprecated
    ALGORITHMS_ON_256_BIT_CURVES = %w[ES256].freeze
    private_constant :JWS_HEADER_LIMIT, :JWS_SIGNATURE_LIMIT, :BASE64URL, :ALGORITHM_BY_CURVE, :EDDSA_NAMES,
                     :ALGORITHMS_ON_256_BIT_CURVES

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
      # the verifier is frozen, the list of its policies is not: add_policy changes it
      @policies = options.policies.dup
      @policy_lock = Mutex.new
      warn_about_deprecated_algorithms
      freeze
    end

    # What is demanded of a SET once it is verified, in the order the policies are asked; a copy.
    def policies
      @policy_lock.synchronize { @policies.dup }
    end

    # Adds a SetPolicy: it is asked about every SET that is verified, after the ones that are
    # there. Returns the verifier.
    def add_policy(policy)
      @policy_lock.synchronize { @policies << policy }
      self
    end

    # Takes a policy out, the first that is equal to the given one; whether there was one.
    def remove_policy(policy)
      @policy_lock.synchronize do
        index = @policies.index(policy)
        @policies.delete_at(index) unless index.nil?
        !index.nil?
      end
    end

    # Implements KnowsIssuer: the issuer of this verifier.
    def knows_issuer?(issuer)
      !Claims.blank?(issuer) && issuer == @issuer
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
      # RFC 8259, section 8.2: a surrogate without its pair is not Unicode. The json gem refuses
      # it since version 2.10 (the payload is no JSON object then, above) and hands it on before.
      # An identifier with one can be neither stored nor sent back as it came, so the SET is
      # refused wherever the text is, also in what the verifier does not read
      unless Unicode.unicode?(header) && Unicode.unicode?(claims)
        raise RejectedError.new(
          ErrorCode::INVALID_REQUEST,
          "The SET holds text that is not Unicode, a surrogate without its pair (RFC 8259, section 8.2)"
        )
      end
      token = validate_claims(claims)
      EasySsf.check_policies(token, policies)
      token
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect}>"
    end

    private

    def warn_about_deprecated_algorithms
      deprecated = ALGORITHMS_ON_256_BIT_CURVES & @accepted
      return if deprecated.empty?

      (@options.logger || EasySsf.logger).warn do
        "SETs may be signed with algorithms on 256-bit elliptic curves, which are being deprecated for JOSE; " \
          "ask the transmitter for RSA with 3072 bits or more, ES384 or ES512 " \
          "transmitter=#{@issuer} algorithms=#{deprecated.join(",")}"
      end
    end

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

      jti = Claims.string_member(claims, "jti")
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no jti claim") if jti.nil?
      if jti.length > MAX_JTI_LENGTH
        raise RejectedError.new(
          ErrorCode::INVALID_REQUEST, "The jti claim of the SET is longer than #{MAX_JTI_LENGTH} characters"
        )
      end
      if jti.include?("\u0000")
        # Unicode, and JSON can write it (RFC 8259, section 7), but PostgreSQL does not take it
        # in a text column: the SET could not be recorded as processed. A limit of the receiver
        # like the length, not a rule of a specification
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The jti claim of the SET holds the character U+0000")
      end

      issued_at = Claims.as_int(claims["iat"])
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no iat claim") if issued_at.nil?
      if issued_at > @options.clock.call.to_i + @options.clock_skew.to_i
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET was issued in the future")
      end

      events = Claims.object_member(claims, "events")
      raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has no events claim") if absent?(events)
      # RFC 8417, section 2.2: the name of an event is a URI. One without a name is refused
      # here, rather than failing in every handler and coming back forever
      if events.each_key.any? { |event_type| Claims.blank?(event_type) }
        raise RejectedError.new(ErrorCode::INVALID_REQUEST, "The SET has an event without an event type")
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
end
