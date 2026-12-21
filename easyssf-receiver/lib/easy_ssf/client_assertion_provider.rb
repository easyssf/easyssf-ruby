# frozen_string_literal: true

# Client authentication at the token endpoint without a secret: with the TLS client certificate
# (RFC 8705), with a JWT the client signs (+private_key_jwt+, RFC 7523) or with a JWT the client
# is given by the platform it runs on (RFC 7523, section 2.2). The ClientAssertionProvider
# protocol and its file implementation, the ClientAssertionSigner of the assertions of
# +private_key_jwt+ and the reading of the private key; the providers themselves are the
# <tt>with_...</tt> factories of ClientCredentialsTokenProvider. The port of +clientauth.py+ of
# the Python port, of +receiver/clientauth.go+ of the Go port and of the additions to
# +ClientCredentialsSsfTransmitterTokenProvider+, +SsfClientAssertionProvider+ and
# +FileSsfClientAssertionProvider+ of +org.easyssf.receiver.transmitter+.
module EasySsf
  # The +client_assertion_type+ of a JWT (RFC 7523, section 2.2).
  CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

  # Provides the JWT the receiver authenticates with at the token endpoint as +client_assertion+
  # (RFC 7523, section 2.2), when the receiver does not sign it itself: a token the platform
  # issues for the workload, such as the projected service account token of a Kubernetes pod,
  # which the authorization server accepts through a federation with the issuer of the platform.
  # Implement it to obtain the assertion in another way than from a file
  # (FileClientAssertionProvider), for example from a metadata service or an agent of the
  # platform. Anything that responds to +call+ is a provider too: see
  # EasySsf.as_client_assertion_provider.
  #
  # The module documents the duck type; an implementation has to be safe for concurrent use.
  module ClientAssertionProvider
    # The assertion, a JWT in compact serialization that is valid now. It is called for every
    # token request, so an implementation that caches the assertion has to mind its expiry. An
    # error, or an empty assertion, fails the token request as if the token endpoint were
    # unavailable; it is tried again.
    def client_assertion
      raise NotImplementedError, "#{self.class.name} does not implement client_assertion"
    end
  end

  class << self
    # The given provider as a ClientAssertionProvider: an object with a +client_assertion+ method
    # as it is, anything else that responds to +call+ (a Proc, a Method, an object) wrapped in a
    # ClientAssertionProviderFunc.
    #
    # Raises ArgumentError for anything else.
    def as_client_assertion_provider(provider)
      return provider if provider.respond_to?(:client_assertion)
      return ClientAssertionProviderFunc.new(provider) if provider.respond_to?(:call)

      raise ArgumentError,
            "a client assertion provider is an object with a client_assertion method or something that " \
            "responds to call, not #{provider.class.name}"
    end
  end
end
