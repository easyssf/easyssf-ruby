# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What a receiver may do at a transmitter (CAEP Interoperability Profile 1.0, section 2.7).
    class ReceiverAccess < Enum
      # The scope of a receiver that reads its streams.
      SCOPE_READ = "ssf.read"
      # The scope of a receiver that manages its streams.
      SCOPE_MANAGE = "ssf.manage"

      # Read the configuration and the status of its streams, and poll them (+ssf.read+).
      READ = value("read")
      # Everything: create, change and delete streams, their status and subjects, ask for a
      # verification (+ssf.manage+).
      MANAGE = value("manage")

      # Whether this access is enough for what needs +needed+.
      def allows?(needed)
        equal?(MANAGE) || needed.equal?(READ)
      end

      # What the scopes of a token allow: everything with +ssf.manage+, reading with +ssf.read+,
      # nothing (+nil+) with neither. +claims+ are the claims of the token, whose scopes are
      # +scope+ as one String (RFC 9068, section 2.2.3) or as an Array, or +scp+.
      def self.of_scopes(claims)
        OAuth2.access_of(claims)
      end
    end
  end
end
