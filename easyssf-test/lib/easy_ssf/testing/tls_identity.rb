# frozen_string_literal: true

require "openssl"
require "securerandom"

module EasySsf
  # Test support for code that receives SETs, see <tt>easy_ssf/testing</tt>; here the identities
  # for tests of mutual TLS.
  module Testing
    # A key with a self-signed certificate, for tests of mutual TLS: the identity of a transmitter
    # that serves over TLS (TestTransmitter#start_tls) or of a receiver that authenticates with
    # its certificate (RFC 8705). EasySsf::Testing.new_tls_identity makes one. +certificate+ is
    # the self-signed certificate (an OpenSSL::X509::Certificate), +key+ its private key (an
    # OpenSSL::PKey::EC). The counterpart of +TestTlsIdentity+ of the Java library.
    TlsIdentity = Data.define(:certificate, :key) do
      # The DER encoding of a certificate (an OpenSSL::X509::Certificate, or DER as it is), or of
      # the one of an identity; a binary String.
      def self.certificate_der(certificate)
        case certificate
        when TlsIdentity then certificate.certificate_der
        when OpenSSL::X509::Certificate then certificate.to_der
        when String then certificate.b
        else raise ArgumentError, "expected a certificate or a TlsIdentity, got #{certificate.class.name}"
        end
      end

      # The certificate, PEM encoded: the trust material for the peer.
      def certificate_pem
        certificate.to_pem
      end

      # The certificate, DER encoded.
      def certificate_der
        certificate.to_der
      end

      # The private key as unencrypted PKCS #8, PEM encoded.
      def key_pem
        key.private_to_pem
      end

      # The +ssl+ options of a Faraday::Connection for a client that presents this identity and
      # trusts the certificates of the given servers (TlsIdentity) only:
      # <tt>Faraday.new(ssl: identity.ssl_options(server))</tt>. The +client_context+ of the
      # Python port.
      def ssl_options(*trusted_servers)
        store = OpenSSL::X509::Store.new
        trusted_servers.flatten.each { |server| store.add_cert(server.certificate) }
        { client_cert: certificate, client_key: key, cert_store: store, verify: true,
          min_version: OpenSSL::SSL::TLS1_2_VERSION }
      end

      # The subject of the certificate, never the key.
      def inspect
        "#<#{self.class.name} #{certificate.subject}>"
      end
    end

    # Makes a key (P-256) and a self-signed certificate with the given common name, valid for the
    # given host names, for a day; a TlsIdentity.
    def self.new_tls_identity(common_name, *hosts)
      key = OpenSSL::PKey::EC.generate("prime256v1")
      name = OpenSSL::X509::Name.new([["CN", common_name.to_s, OpenSSL::ASN1::UTF8STRING]])
      now = Time.now
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = SecureRandom.random_number(1 << 63) + 1
      certificate.subject = name
      certificate.issuer = name
      certificate.public_key = key
      certificate.not_before = now - 3600
      certificate.not_after = now + (24 * 3600)
      extensions = OpenSSL::X509::ExtensionFactory.new(certificate, certificate)
      certificate.add_extension(extensions.create_extension("basicConstraints", "CA:TRUE", true))
      certificate.add_extension(extensions.create_extension("keyUsage", "digitalSignature,keyCertSign", true))
      certificate.add_extension(extensions.create_extension("extendedKeyUsage", "serverAuth,clientAuth", false))
      certificate.add_extension(extensions.create_extension("subjectKeyIdentifier", "hash", false))
      names = hosts.flatten.map { |host| "DNS:#{host}" }
      unless names.empty?
        certificate.add_extension(extensions.create_extension("subjectAltName", names.join(","),
                                                              false))
      end
      certificate.sign(key, "SHA256")
      TlsIdentity.new(certificate: certificate, key: key)
    end
  end
end
