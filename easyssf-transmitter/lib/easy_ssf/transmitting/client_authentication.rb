# frozen_string_literal: true

module EasySsf
  module Transmitting
    # How the transmitter authenticates at the introspection endpoint, as a client that has a
    # secret (OpenID Connect Core 1.0, section 9).
    class ClientAuthentication < Enum
      # Identifier and secret in the +Authorization+ header (RFC 6749, section 2.3.1).
      CLIENT_SECRET_BASIC = value("client_secret_basic")
      # Identifier and secret in the form, next to the token.
      CLIENT_SECRET_POST = value("client_secret_post")
      # A JWT the client signs with its secret (RFC 7523, section 2.2), so that the secret
      # itself is not sent.
      CLIENT_SECRET_JWT = value("client_secret_jwt")

      # The method by its name as an authorization server and a client registration have it, in
      # any case; +nil+ for one that is not known here.
      def self.named(name)
        from_value(name.to_s.strip.downcase)
      end
    end
  end
end
