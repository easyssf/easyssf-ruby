# frozen_string_literal: true

require "test_helper"

# The configuration: the environment variables and defaults of the Java and Go examples, and the
# receiver configuration the application starts with.
class ConfigTest < Minitest::Test
  Config = OidcClient::Config

  def test_defaults_are_the_ones_of_the_ssf_demo_realm
    config = Config.from_env({})

    assert_equal "http://localhost:8080/realms/ssf-demo", config.issuer
    assert_equal "example-oidc-client", config.client_id
    assert_equal "example-oidc-client-secret", config.client_secret
    assert_equal "http://localhost:8082", config.base_url
    assert_equal "http://host.docker.internal:8082/ssf/push", config.push_url
    assert_equal "http://localhost:8082/login/oauth2/code/keycloak", config.redirect_uri
    assert_equal "http://localhost:8080/realms/ssf-demo/account", config.account_console
    refute_includes config.inspect, "secret"
  end

  def test_environment_overrides_the_defaults
    config = Config.from_env(
      { "KEYCLOAK_ISSUER" => "https://id.example/realms/demo", "KEYCLOAK_CLIENT_SECRET" => "another",
        "BASE_URL" => "https://app.example/", "SSF_PUSH_URL" => "https://app.example/ssf/push" }
    )

    assert_equal "https://id.example/realms/demo", config.issuer
    assert_equal "another", config.client_secret
    assert_equal "https://app.example", config.base_url, "without the trailing slash"
    assert_equal "https://app.example/login/oauth2/code/keycloak", config.redirect_uri
    assert_equal "https://app.example/ssf/push", config.push_url
    # a variable that is set but empty is not set
    assert_equal "http://localhost:8082", Config.from_env({ "BASE_URL" => "" }).base_url
  end

  def test_receiver_configuration_is_valid_and_registers_a_push_stream
    receiver = Config.from_env({}).receiver_config

    assert_empty receiver.validate
    assert_equal "http://localhost:8080/realms/ssf-demo", receiver.transmitter_issuer
    assert_equal "receiver", receiver.stream.management
    assert_equal %w[CaepSessionRevoked CaepCredentialChange], receiver.stream.events_requested
    assert_equal "/ssf/push", receiver.push.endpoint_path
    assert_equal "http://host.docker.internal:8082/ssf/push", receiver.push.delivery_endpoint_url
    assert_equal "Bearer example-oidc-client-push-secret", receiver.push.expected_auth_header
    assert_equal "http://localhost:8080/realms/ssf-demo/protocol/openid-connect/token", receiver.oauth2.token_uri
    assert_equal %w[ssf.read ssf.manage], receiver.oauth2.scopes
    assert_equal 14 * 86_400, receiver.revocation.ttl
  end

  # The application as bin/oidc-client assembles it: nothing is called before the receiver starts.
  def test_application_is_assembled_from_the_defaults_without_calling_keycloak
    application = OidcClient.build(Config.from_env({}), logger: Logger.new(File::NULL))

    assert_equal "/ssf/push", application.receiver.push_endpoint_path
    refute_predicate application.receiver, :started?
    assert_equal 0, application.sessions.size
  ensure
    application&.receiver&.close
  end
end
