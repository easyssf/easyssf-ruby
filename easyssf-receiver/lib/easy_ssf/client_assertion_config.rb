# frozen_string_literal: true

module EasySsf
  # The JWT of the platform the client authenticates with at the token endpoint, with the client
  # authentication method +client-assertion+.
  class ClientAssertionConfig < Internal::ConfigSection
    # The file that holds the JWT, such as the projected service account token of a Kubernetes
    # pod. It is read for every token request. When not set, the +client_assertion_provider+ given
    # to the receiver provides the JWT.
    setting :file, :string
  end
end
