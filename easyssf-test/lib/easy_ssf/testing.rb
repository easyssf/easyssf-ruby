# frozen_string_literal: true

require "easy_ssf"
require "easy_ssf/signing"
require "faraday"

require_relative "testing/manual_clock"
require_relative "testing/signing_key"
require_relative "testing/keys"
require_relative "testing/assertion_error"
require_relative "testing/waiting"
require_relative "testing/request"
require_relative "testing/response"
require_relative "testing/in_process_adapter"
require_relative "testing/metadata_location"
require_relative "testing/reported_error"
require_relative "testing/client_authentication"
require_relative "testing/tls_identity"
require_relative "testing/tls_adapter"
require_relative "testing/tls_server"
require_relative "testing/test_transmitter"

module EasySsf
  # Test support for code that receives SETs: TestTransmitter, an in-process transmitter that
  # signs SETs, serves metadata and a JWK Set, issues tokens and emulates stream management and
  # the poll endpoint; the waiting helpers +eventually+ and +during+; ManualClock; and the signing
  # helpers. The port of +easyssf-test+ of the Java library.
  #
  # This file is the entry point of the +easyssf-test+ gem: <tt>require "easy_ssf/testing"</tt>.
  module Testing
    # A <tt>Faraday::Connection</tt> that answers requests for the hosts of the given transmitters
    # in-process, each from its handler, and refuses every other host with a
    # <tt>Faraday::ConnectionFailed</tt>, so a test never reaches the network. It has no
    # middleware: bodies are Strings. TestTransmitter#client is one for a single transmitter; a
    # receiver with several transmitters gets one for all of them.
    #
    # The block, if given, is the interceptor of the InProcessAdapter: it sees every Request
    # first, answers it with what it returns and lets it through to the transmitter with +nil+.
    #
    #   flaky = EasySsf::Testing.client_for(transmitter) do |request|
    #     raise Faraday::ConnectionFailed, "connection refused" if (attempts += 1) == 1
    #     EasySsf::Testing::Response.new(302, { "Location" => to }) if request.path.start_with?("/redirect/")
    #   end
    #   mock = EasySsf::Testing.client_for { |request| EasySsf::Testing::Response.json(200, { "keys" => [] }) }
    def self.client_for(*transmitters, &interceptor)
      Faraday.new { |faraday| faraday.adapter InProcessAdapter, *transmitters.flatten, interceptor: interceptor }
    end

    # The audience of the SETs the transmitter signs by default.
    AUDIENCE = "https://receiver.example"

    # The client id the token endpoint accepts.
    CLIENT_ID = "receiver"

    # The client secret the token endpoint accepts.
    CLIENT_SECRET = "receiver-secret"

    # The access token the token endpoint issues until TestTransmitter#expire_access_tokens.
    ACCESS_TOKEN = "transmitter-access-token"

    # The +typ+ of a SET (RFC 8417, section 2.3), EasySsf::Signing::SECEVENT_JWT_TYPE.
    SECEVENT_JWT_TYPE = Signing::SECEVENT_JWT_TYPE

    # The +typ+ of a plain JWT (RFC 7519, section 5.1), EasySsf::Signing::JWT_TYPE.
    JWT_TYPE = Signing::JWT_TYPE

    extend Keys
    extend Waiting
  end
end

# where the exceptions of the library are made, see EasySsf::Uris.reason_of
EasySsf::Uris.library_root(__dir__)
