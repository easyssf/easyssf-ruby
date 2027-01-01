# frozen_string_literal: true

module ResourceServer
  # An access token that is not acceptable; the message is the +error_description+ of the
  # challenge.
  class AuthError < StandardError; end
end
