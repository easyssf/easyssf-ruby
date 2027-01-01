# frozen_string_literal: true

require "jwt"
require "openssl"

module EasySsf
  # How long a client assertion the receiver signs is valid, in seconds: a minute.
  CLIENT_ASSERTION_LIFETIME = 60

  # Signs the JWTs a client authenticates with at the token endpoint, +private_key_jwt+ (OpenID
  # Connect Core 1.0, section 9; RFC 7523, sections 2.2 and 3): every assertion is new and valid
  # for CLIENT_ASSERTION_LIFETIME, with the client id as +iss+ and +sub+, a +jti+ of its own, as
  # the authorization server may refuse a second use, and the audience given to #sign. Immutable
  # and safe for concurrent use.
  class ClientAssertionSigner
    RSA_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512].freeze
    # The ES algorithm of each curve (RFC 7518, section 3.4), by the name OpenSSL has for it.
    EC_ALGORITHM_BY_CURVE = { "prime256v1" => "ES256", "secp384r1" => "ES384", "secp521r1" => "ES512" }.freeze
    NOT_A_KEY = "the private key must be an RSA key or an EC key of the curve P-256, P-384 or P-521"
    private_constant :RSA_ALGORITHMS, :EC_ALGORITHM_BY_CURVE, :NOT_A_KEY

    # The JWS algorithm of the assertions.
    attr_reader :algorithm
    # The +kid+ header of the assertions, +nil+ if none is sent.
    attr_reader :key_id

    # The algorithm a key signs client assertions with: +RS256+ for an RSA key; for an EC key the
    # curve decides (RFC 7518, section 3.4).
    #
    # Raises ArgumentError for anything that is not a private RSA key or a private EC key of the
    # curves P-256, P-384 and P-521.
    def self.default_algorithm(key)
      case key
      when OpenSSL::PKey::RSA
        raise ArgumentError, "#{NOT_A_KEY}, not a public key" unless key.private?

        "RS256"
      when OpenSSL::PKey::EC
        raise ArgumentError, "#{NOT_A_KEY}, not a public key" unless key.private?

        EC_ALGORITHM_BY_CURVE[key.group.curve_name] or
          raise ArgumentError, "#{NOT_A_KEY}, not #{key.group.curve_name}"
      else
        raise ArgumentError, "#{NOT_A_KEY}, not a #{key.class.name}"
      end
    end

    # +client_id+ is the client id of the receiver, +private_key+ the RSA or EC key to sign with
    # (an OpenSSL::PKey::RSA or OpenSSL::PKey::EC, see EasySsf.load_private_key), +key_id+ the
    # +kid+ header of the assertion, by which an authorization server picks the key from the JWK
    # Set of the client; +nil+ or blank sends none. +algorithm+ is the JWS algorithm: +nil+ or
    # blank is +RS256+ for an RSA key and +ES256+, +ES384+ or +ES512+ by the curve of an EC key;
    # an RSA key also signs with +RS384+, +RS512+, +PS256+, +PS384+ or +PS512+ when asked to.
    #
    # Raises ArgumentError for an empty client id, a key that is not a private RSA or EC key of
    # the curves P-256, P-384 and P-521, an algorithm that does not fit the key, and a
    # certificate that is not the one of the private key.
    #
    # +certificate+ is the certificate of the private key (an OpenSSL::X509::Certificate), for an
    # authorization server that finds the key of the client by its certificate, Microsoft Entra
    # ID for instance: the assertion then names it in its <tt>x5t#S256</tt> header, the SHA-256
    # thumbprint of its DER encoding (RFC 7515, section 4.1.8), next to the +kid+ if one is set.
    def initialize(client_id, private_key, key_id: nil, algorithm: nil, certificate: nil)
      raise ArgumentError, "the client id must not be empty" if Claims.blank?(client_id)

      fitting = self.class.default_algorithm(private_key)
      requested = algorithm.to_s.strip
      if !requested.empty? && requested != fitting
        unless private_key.is_a?(OpenSSL::PKey::RSA) && RSA_ALGORITHMS.include?(requested)
          raise ArgumentError,
                "the algorithm #{requested} does not fit the key of the client, whose algorithm is #{fitting}"
        end
        fitting = requested
      end
      @client_id = client_id.dup.freeze
      @key = private_key
      @key_id = Claims.blank?(key_id) ? nil : key_id.strip.freeze
      @thumbprint = certificate.nil? ? nil : Internal.certificate_thumbprint(certificate, private_key)
      @algorithm = fitting.dup.freeze
      freeze
    end

    # A new assertion for the audience, issued at +now+ (a Time): RFC 7523, section 3 for the
    # claims. It has the +typ+ header +JWT+ and the claim +nbf+, the time it was issued at. Both
    # are optional in RFC 7523 and listed by Microsoft Entra ID; an authorization server that
    # validates +nbf+ and whose clock is behind the receiver's by more than it tolerates refuses
    # the assertion as not yet valid.
    def sign(audience, now)
      header = { "alg" => @algorithm, "typ" => "JWT" }
      header["kid"] = @key_id unless @key_id.nil?
      header["x5t#S256"] = @thumbprint unless @thumbprint.nil?
      issued_at = now.to_i
      claims = {
        "iss" => @client_id, "sub" => @client_id, "aud" => audience, "jti" => EasySsf.new_jti,
        "iat" => issued_at, "nbf" => issued_at, "exp" => issued_at + CLIENT_ASSERTION_LIFETIME
      }
      token = JWT::Token.new(payload: claims, header: header)
      token.sign!(algorithm: @algorithm, key: @key)
      token.jwt
    end

    # The algorithm and the key id, never the key.
    def inspect
      "#<#{self.class.name} algorithm=#{@algorithm.inspect} key_id=#{@key_id.inspect}>"
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    PRIVATE_KEY_BLOCK = /-----BEGIN ((?:ENCRYPTED |RSA |EC )?PRIVATE KEY)-----.*?-----END \1-----/m
    private_constant :PRIVATE_KEY_BLOCK

    CERTIFICATE_BLOCK = /-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m
    private_constant :CERTIFICATE_BLOCK

    # The first certificate block of a PEM document, +nil+ if it has none.
    def self.certificate_block(content)
      content.to_s.b[CERTIFICATE_BLOCK]
    end

    # The <tt>x5t#S256</tt> of a certificate (RFC 7515, section 4.1.8), the SHA-256 digest of its
    # DER encoding in base64url without padding.
    #
    # Raises ArgumentError if the certificate is not the one of the private key.
    def self.certificate_thumbprint(certificate, private_key)
      matches = begin
        certificate.check_private_key(private_key)
      rescue OpenSSL::OpenSSLError
        false # a key of another type
      end
      unless matches
        subject = certificate.subject.to_s(OpenSSL::X509::Name::RFC2253)
        raise ArgumentError, "the certificate #{subject} is not the one of the private key"
      end

      [OpenSSL::Digest::SHA256.digest(certificate.to_der)].pack("m0").tr("+/", "-_").delete("=").freeze
    end

    # The first private key block of a PEM document, +nil+ if it has none.
    def self.private_key_block(content)
      content.to_s.b[PRIVATE_KEY_BLOCK]
    end
  end

  class << self
    # The RSA or EC private key of a PEM document (an OpenSSL::PKey::RSA or OpenSSL::PKey::EC):
    # PKCS #8 (<tt>PRIVATE KEY</tt>, <tt>ENCRYPTED PRIVATE KEY</tt>), PKCS #1 (<tt>RSA PRIVATE
    # KEY</tt>) or SEC 1 (<tt>EC PRIVATE KEY</tt>). Other blocks before the key, a certificate for
    # instance, are skipped. +password+ is the password of an encrypted key; +nil+ or empty for a
    # key that is not.
    #
    # Raises ArgumentError if the document holds no private key, the key is encrypted and the
    # password missing or wrong, or the key is not an RSA or EC key of a supported curve. The
    # message never contains the document.
    def parse_private_key_pem(content, password: nil)
      block = Internal.private_key_block(content)
      raise ArgumentError, "it holds no private key in PEM format" if block.nil?

      begin
        # always a password: without one OpenSSL asks for it on the terminal
        key = OpenSSL::PKey.read(block, password.to_s)
      rescue OpenSSL::PKey::PKeyError, ArgumentError
        raise ArgumentError, "the private key cannot be read, or its password is wrong"
      end
      ClientAssertionSigner.default_algorithm(key)
      key
    end

    # The certificate of <tt>easyssf.receiver.oauth2.private-key-jwt.certificate</tt> (an
    # OpenSSL::X509::Certificate): the PEM content itself, or its location, a path with or
    # without the <tt>file:</tt> prefix. Other blocks before the certificate are skipped.
    #
    # Raises SystemCallError (or IOError) if the file cannot be read, and ArgumentError if it
    # holds no certificate that can be read. The message never contains the document.
    def load_certificate(value)
      content = value.include?("-----BEGIN ") ? value : File.binread(value.strip.delete_prefix("file:"))
      block = Internal.certificate_block(content)
      raise ArgumentError, "it holds no certificate in PEM format" if block.nil?

      OpenSSL::X509::Certificate.new(block)
    rescue OpenSSL::X509::CertificateError
      raise ArgumentError, "the certificate cannot be read"
    end

    # The private key of <tt>easyssf.receiver.oauth2.private-key-jwt.private-key</tt>: the PEM
    # content itself, or its location, a path with or without the <tt>file:</tt> prefix.
    #
    # Raises SystemCallError (or IOError) if the file cannot be read, and ArgumentError as
    # parse_private_key_pem.
    def load_private_key(value, password: nil)
      return parse_private_key_pem(value, password: password) if value.include?("-----BEGIN ")

      parse_private_key_pem(File.binread(value.strip.delete_prefix("file:")), password: password)
    end
  end
end
