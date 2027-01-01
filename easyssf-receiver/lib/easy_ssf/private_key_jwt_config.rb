# frozen_string_literal: true

module EasySsf
  # The JWT the client authenticates with at the token endpoint, with the client authentication
  # method +private-key-jwt+.
  class PrivateKeyJwtConfig < Internal::ConfigSection
    # The private key of this receiver to sign the JWT with, an RSA or EC key in PEM format: its
    # location (<tt>file:/etc/ssf/receiver.key</tt> or a plain path) or the PEM content itself.
    setting :private_key, :string, secret: true
    # The password of the private key, if it is encrypted.
    setting :private_key_password, :string, secret: true
    # The key id (+kid+) of the JWT, by which the authorization server picks the key from the JWK
    # Set of the client. None is sent when not set.
    setting :key_id, :string
    # The JWS algorithm of the JWT. When not set: +RS256+ for an RSA key, +ES256+, +ES384+ or
    # +ES512+ by the curve of an EC key.
    setting :algorithm, :string
    # The certificate of the private key in PEM format, its location
    # (<tt>file:/etc/ssf/receiver.crt</tt> or a plain path) or the PEM content itself, for an
    # authorization server that finds the key of the client by its certificate, Microsoft Entra
    # ID for instance: the JWT names it in its <tt>x5t#S256</tt> header. A certificate that is
    # not the one of the private key is refused.
    setting :certificate, :string
    # The audience (+aud+) of the JWT, for an authorization server that expects its issuer there.
    # The token endpoint when not set.
    setting :audience, :string
  end
end
