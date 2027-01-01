# frozen_string_literal: true

require "test_helper"
require "json"
require "easy_ssf"

# +SsfUrisTests+ of the Java library, +tests/test_uris.py+ of the Python port: a URL in a
# message, a log line or what shows the state of an application has no query, no fragment and no
# user information.
class UrisTest < Minitest::Test
  Uris = EasySsf::Uris
  Settings = EasySsf::Settings
  SettingsError = EasySsf::SettingsError

  def test_url_in_a_message_has_no_query_fragment_or_user_information
    [
      "https://transmitter.example/poll?token=s3cr3t", "https://transmitter.example/poll#s3cr3t",
      "https://user:s3cr3t@transmitter.example/poll", "https://s3cr3t@transmitter.example/poll?x=1#y",
      "https://not a url/?token=s3cr3t", "https://transmitter.example:port/poll?token=s3cr3t", "urn:s3cr3t",
      "/poll?token=s3cr3t", "poll?token=s3cr3t", "s3cr3t@host", "https://[::1/poll?token=s3cr3t"
    ].each do |secret|
      refute_includes Uris.for_message(secret), "s3cr3t", secret
    end
  end

  def test_url_in_a_message_keeps_scheme_host_port_and_path_and_says_what_is_left_out
    assert_equal "https://transmitter.example:8443/tenants/a/poll",
                 Uris.for_message("https://transmitter.example:8443/tenants/a/poll")
    assert_equal "https://transmitter.example", Uris.for_message("https://transmitter.example")
    assert_equal "https://transmitter.example/poll (the rest of the URL is left out)",
                 Uris.for_message("https://transmitter.example/poll?token=x")
    assert_equal "http://[::1]:9000/poll (the rest of the URL is left out)",
                 Uris.for_message("http://[::1]:9000/poll?x=s3cr3t")
  end

  def test_text_that_is_no_url_is_left_as_it_is
    assert_equal "acme", Uris.for_message("acme")
    assert_equal "", Uris.for_message("")
    # nil is "nil" here, "None" in Python
    assert_equal "nil", Uris.for_message(nil)
    assert_equal "/ssf/push", Uris.for_message("/ssf/push")
  end

  def test_url_with_user_information_is_told
    # nothing of SSF logs in with a password in a URL
    ["https://user@idp.example/", "https://user:s3cr3t@idp.example/poll", "https://:x@idp.example"].each do |url|
      assert_equal [url, true], [url, Uris.user_information?(url)]
    end
    ["https://idp.example/poll?mail=a@b.example", "https://idp.example/@x", "idp.example", "", "https://[",
     nil].each do |url|
      refute Uris.user_information?(url), url.inspect
    end
  end

  def test_exception_of_somebody_else_is_named_by_its_type_and_not_quoted
    # the message of an HTTP client, a parser or a handler may quote a URL as it is
    refused = assert_raises(IOError) { raise IOError, "could not reach https://idp.example/token?client_secret=s3cr3t" }

    assert_equal "IOError", Uris.reason_of(refused)
    assert_equal "JSON::ParserError", Uris.reason_of(assert_raises(JSON::ParserError) { JSON.parse("{s3cr3t") })
    assert_equal "unknown", Uris.reason_of(nil)
  end

  def test_exception_of_easyssf_says_it_in_its_own_words_only_if_easyssf_made_it
    # made by easyssf: the settings refuse a namespace
    refused = assert_raises(SettingsError) { Settings.new(event_families: { "reason-demo" => "no namespace" }).apply }

    refute_empty refused.message
    assert_equal refused.message, Uris.reason_of(refused)
    # an application can make an exception of easyssf with words of its own, in a store or a
    # token provider for instance; so is what an exception says that was never raised
    made_here = assert_raises(SettingsError) do
      raise SettingsError.new(Settings::EVENT_ALIAS, "a", "b", "https://idp.example/poll?token=s3cr3t")
    end

    assert_equal "EasySsf::SettingsError", Uris.reason_of(made_here)
    never_raised = SettingsError.new(Settings::EVENT_ALIAS, "a", "b", "token=s3cr3t")

    assert_equal "EasySsf::SettingsError", Uris.reason_of(never_raised)
  end

  # not in the Python suite, where the check is the one of the receiver's URI policy
  def test_loopback_is_a_loopback_address_and_no_name_that_looks_like_one
    ["http://localhost:8080/x", "http://app.localhost", "http://127.0.0.1", "http://127.8.9.1:1/", "http://[::1]:9/",
     "HTTP://LOCALHOST"].each do |url|
      assert_equal [url, true], [url, Uris.loopback?(url)]
    end
    ["http://127.attacker.example", "http://localhost.example", "https://idp.example", "http://10.0.0.1", "", nil,
     "localhost"].each do |url|
      refute Uris.loopback?(url), url.inspect
    end
  end
end
