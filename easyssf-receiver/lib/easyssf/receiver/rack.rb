# frozen_string_literal: true

require_relative "../receiver"

module EasySsf
  # The receiver on Rack: the push endpoint as a Rack application and the middleware that rejects
  # revoked access tokens, and for a configured Receiver its push endpoint, its health and its
  # lifecycle (+rack/receiver+), for Rails, Sinatra, Hanami, Roda or a plain +config.ru+. Speaks the
  # Rack protocol without requiring the rack gem. Not loaded by <tt>require "easyssf/receiver"</tt>:
  # <tt>require "easyssf/receiver/rack"</tt>.
  module Rack
  end
end

require_relative "rack/push"
require_relative "rack/revocation"
require_relative "rack/receiver"
