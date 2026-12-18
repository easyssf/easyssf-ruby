# frozen_string_literal: true

module EasySsf
  module Testing
    # Where the transmitter publishes its metadata.
    class MetadataLocation < Enum
      # SSF 1.0, section 7.2: <tt>/.well-known/ssf-configuration</tt> followed by the path of the issuer.
      SSF = value("ssf")
      # <tt>/.well-known/ssf-configuration</tt> under the path of the issuer, as OpenID Connect
      # Discovery places its document and some transmitters do.
      OIDC_STYLE = value("oidc-style")
      # No metadata is published.
      NONE = value("none")

      # The location itself, or the one named by a String or Symbol (<tt>:ssf</tt>,
      # <tt>:oidc_style</tt>, <tt>:none</tt>).
      #
      # Raises ArgumentError for anything else.
      def self.of(value)
        value = value.to_s.tr("_", "-") if value.is_a?(Symbol)
        super
      end
    end
  end
end
