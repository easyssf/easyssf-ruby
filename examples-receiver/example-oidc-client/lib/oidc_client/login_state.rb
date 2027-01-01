# frozen_string_literal: true

module OidcClient
  # What a login in progress remembers between the redirect to the provider and the callback:
  # the +state+ of the authorization request, the +nonce+ the ID token has to carry and the PKCE
  # +verifier+.
  LoginState = Data.define(:state, :nonce, :verifier) do
    # Without the values, which are secrets of the login.
    def inspect
      "#<#{self.class.name}>"
    end
  end
end
