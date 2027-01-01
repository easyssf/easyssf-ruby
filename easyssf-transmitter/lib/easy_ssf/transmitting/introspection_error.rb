# frozen_string_literal: true

module EasySsf
  module Transmitting
    # An authorization server could not be asked about a token: its introspection endpoint did
    # not answer, answered with another status than 200 (RFC 7662, section 2.3), or not with a
    # JSON object. The message names the endpoint without its query and quotes nothing of what
    # was answered.
    class IntrospectionError < StandardError; end
  end
end
