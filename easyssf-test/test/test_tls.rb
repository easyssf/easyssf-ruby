# frozen_string_literal: true

require "test_helper"
require "json"
require "uri"
require "easy_ssf/testing"

# The TestTransmitter over TLS on a loopback port, for mutual TLS: the port of +tests/test_tls.py+
# of +easyssf-test+ of the Python port. These are the tests that open a socket.
#
# Python's <tt>async with await transmitter.start_tls(...)</tt> is the block of
# TestTransmitter#start_tls; an +httpx.ConnectError+ is a <tt>Faraday::ConnectionFailed</tt> or,
# for a failed handshake, a <tt>Faraday::SSLError</tt>.
class TlsTest < Minitest::Test
  T = EasySsf::Testing
  TestTransmitter = T::TestTransmitter
  ACCESS_TOKEN = T::ACCESS_TOKEN
  CLIENT_ID = T::CLIENT_ID
  CLIENT_SECRET = T::CLIENT_SECRET
  AUTH = { "Authorization" => "Bearer #{ACCESS_TOKEN}" }.freeze
  FORM = { "grant_type" => "client_credentials", "client_id" => CLIENT_ID }.freeze
  # one identity per process, as the fixtures of the module in the Python tests
  SERVER = T.new_tls_identity("transmitter", "transmitter.example")
  RECEIVER = T.new_tls_identity("receiver")
  OTHER = T.new_tls_identity("other")

  attr_reader :transmitter

  def setup
    @transmitter = TestTransmitter.new
  end

  def post_form(client, form, headers = {})
    client.post(transmitter.token_url, URI.encode_www_form(form),
                { "Content-Type" => "application/x-www-form-urlencoded" }.merge(headers))
  end

  def post_json(client, url, value)
    client.post(url, JSON.generate(value), AUTH.merge("Content-Type" => "application/json"))
  end

  def description_of(response)
    JSON.parse(response.body)["error_description"]
  end

  def test_tls_identity_is_a_self_signed_certificate_for_its_hosts
    identity = T.new_tls_identity("transmitter", "transmitter.example", "other.example")
    certificate = identity.certificate

    assert_equal certificate.subject, certificate.issuer
    assert_equal "CN=transmitter", certificate.subject.to_s(OpenSSL::X509::Name::RFC2253)
    names = certificate.extensions.find { |extension| extension.oid == "subjectAltName" }.value

    assert_equal "DNS:transmitter.example, DNS:other.example", names
    assert certificate.verify(identity.key), "self-signed"
    assert identity.certificate_pem.start_with?("-----BEGIN CERTIFICATE-----")
    assert identity.key_pem.start_with?("-----BEGIN PRIVATE KEY-----")
    assert_equal certificate.to_der, OpenSSL::X509::Certificate.new(identity.certificate_der).to_der
    assert_equal identity.certificate_der, T::TlsIdentity.certificate_der(identity)
    assert_equal identity.certificate_der, T::TlsIdentity.certificate_der(certificate)
    refute_equal identity.certificate_der, T.new_tls_identity("transmitter").certificate_der
    options = identity.ssl_options(identity)

    assert_same identity.certificate, options[:client_cert]
    assert_kind_of OpenSSL::X509::Store, options[:cert_store]
    refute_includes identity.inspect, "PRIVATE"
    assert_includes identity.inspect, "transmitter"
  end

  def test_tls_client_refuses_other_hosts_and_an_untrusted_server
    transmitter.start_tls(SERVER) do |server|
      client = server.client
      ["https://elsewhere.example/", "http://transmitter.example/", "https://transmitter.example:8443/"].each do |url|
        failed = assert_raises(Faraday::ConnectionFailed, url) { client.get(url) }

        assert_match(/no route/, failed.message)
      end
      # a client that trusts another certificate than the one of the server
      distrusting = Faraday.new("https://127.0.0.1:#{server.port}", ssl: OTHER.ssl_options(OTHER))

      assert_raises(Faraday::SSLError, Faraday::ConnectionFailed) { distrusting.get("/") }
    end

    assert_equal 0, transmitter.requests
  end

  def test_tls_handshake_fails_for_a_client_certificate_that_is_not_trusted
    transmitter.start_tls(SERVER, RECEIVER) do |server|
      assert_raises(Faraday::SSLError, Faraday::ConnectionFailed) { server.client(OTHER).get(transmitter.jwks_url) }
      assert_equal 0, transmitter.requests
      assert_equal 200, server.client(RECEIVER).get(transmitter.jwks_url).status
    end
  end

  def test_tls_client_auth_refuses_a_client_without_or_with_another_certificate
    transmitter.require_client_certificate(RECEIVER.certificate)
    transmitter.start_tls(SERVER, RECEIVER, OTHER) do |server|
      none = post_form(server.client, FORM)

      assert_equal 401, none.status
      assert_equal({ "error" => "invalid_client", "error_description" => "The client presented no certificate" },
                   JSON.parse(none.body))
      other = post_form(server.client(OTHER), FORM)

      assert_equal 401, other.status
      assert_equal "The certificate CN=other is not the one of the client", description_of(other)
      no_client_id = post_form(server.client(RECEIVER), { "grant_type" => "client_credentials" })

      assert_equal "client_id is missing or wrong", description_of(no_client_id)
      # the secret is of no use
      basic = { "Authorization" => "Basic #{["#{CLIENT_ID}:#{CLIENT_SECRET}"].pack("m0")}" }
      secret = post_form(server.client, { "grant_type" => "client_credentials" }, basic)

      assert_equal 401, secret.status
    end
    # nor is the in-process client, which has no handshake
    assert_equal 401, post_form(transmitter.client, FORM).status
    assert_equal 0, transmitter.token_requests
    assert_equal 5, transmitter.client_authentication_failures.size
  end

  def test_tls_client_auth_binds_the_access_token_to_the_certificate
    transmitter.require_client_certificate(RECEIVER)
    streams = "#{transmitter.issuer}/ssf/streams"
    transmitter.start_tls(SERVER, RECEIVER, OTHER) do |server|
      receiver = server.client(RECEIVER)
      issued = post_form(receiver, FORM)

      assert_equal 200, issued.status
      assert_equal ACCESS_TOKEN, JSON.parse(issued.body)["access_token"]
      # RFC 8705, section 3: the token without the certificate, or with another
      [server.client, server.client(OTHER), transmitter.client].each do |client|
        stolen = client.get(streams, nil, AUTH)

        assert_equal 401, stolen.status
        assert_equal 'Bearer error="invalid_token"', stolen.headers["WWW-Authenticate"]
      end
      polled = post_json(transmitter.client, transmitter.poll_url, {})

      assert_equal 401, polled.status
      assert_equal 0, transmitter.poll_requests
      at = "The access token is bound to a certificate the client did not present at"

      assert_equal ["#{at} ssf/streams", "#{at} ssf/streams", "#{at} ssf/streams", "#{at} ssf/poll"],
                   transmitter.client_authentication_failures
      # with the certificate
      created = post_json(receiver, streams, { "delivery" => { "method" => EasySsf::POLL_URI } })

      assert_equal 201, created.status
      assert_equal transmitter.poll_url, JSON.parse(created.body)["delivery"]["endpoint_url"]
      transmitter.queue_set(transmitter.set("CaepSessionRevoked", nil))
      sets = post_json(receiver, transmitter.poll_url, { "returnImmediately" => true })

      assert_equal 1, JSON.parse(sets.body)["sets"].size
      # documents need neither token nor certificate
      assert_equal 200, server.client.get(transmitter.jwks_url).status
    end
    # the secret again: the token is bound to no certificate
    transmitter.require_client_secret

    assert_equal 200, transmitter.client.get(streams, nil, AUTH).status
  end

  def test_closed_tls_server_refuses_connections
    server = transmitter.start_tls(SERVER)
    port = server.port
    client = server.client
    server.close
    server.close # again: nothing to do

    assert_predicate server, :closed?
    assert_raises(Faraday::ConnectionFailed) { client.get(transmitter.jwks_url) }
    assert_operator port, :positive?
    assert_includes server.inspect, port.to_s
  end

  # Ruby only: the block form returns what the block returns and closes the server when it raises.
  def test_start_tls_with_a_block_closes_the_server
    seen = nil
    result = transmitter.start_tls(SERVER) do |server|
      seen = server
      :done
    end

    assert_equal :done, result
    assert_predicate seen, :closed?
    assert_raises(RuntimeError) do
      transmitter.start_tls(SERVER) do |server|
        seen = server
        raise "boom"
      end
    end
    assert_predicate seen, :closed?
  end
end
