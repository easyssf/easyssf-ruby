# frozen_string_literal: true

require "bundler/setup"
require "minitest/autorun"
require "json"
require "logger"
require "stringio"
require "rack/test"
require "easy_ssf/receiver"
require "easy_ssf/testing"
require "example_transmitter"

# What the tests of the example share.
module ExampleTransmitterTesting
  NO_LOG = Logger.new(File::NULL)

  # A Faraday::Connection that answers every request with the Rack application, in-process: what
  # a receiver calls the transmitter with.
  def client_for(rack)
    EasySsf::Testing.client_for do |request|
      body = request.body.to_s
      env = { "REQUEST_METHOD" => request.http_method.to_s.upcase, "PATH_INFO" => request.url.path,
              "SCRIPT_NAME" => "", "QUERY_STRING" => request.url.query.to_s,
              "rack.url_scheme" => request.url.scheme, "HTTP_HOST" => request.url.host,
              "rack.input" => StringIO.new(body), "CONTENT_LENGTH" => body.bytesize.to_s }
      request.headers.each do |name, value|
        key = name.upcase.tr("-", "_")
        env[%w[CONTENT_TYPE CONTENT_LENGTH].include?(key) ? key : "HTTP_#{key}"] = value
      end
      status, headers, answer = rack.call(env)
      [status, headers, answer.to_a.join]
    end
  end
end
