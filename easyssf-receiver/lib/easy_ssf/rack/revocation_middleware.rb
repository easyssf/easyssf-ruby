# frozen_string_literal: true

module EasySsf
  module Rack
    # A Rack middleware that rejects requests whose access token was revoked with
    # 401 Unauthorized and a +www-authenticate+ header (REVOKED_WWW_AUTHENTICATE; RFC 6750, 3.1).
    # Mount it after the middleware that validates the access token and leaves its claims in the
    # +env+. A failure of the store answers 503. The counterpart of the ASGI +RevocationMiddleware+
    # of the Python port.
    #
    #   use EasySsf::Rack::RevocationMiddleware, store: store, extract: lambda { |env|
    #     token = env["myapp.access_token"] # left there by the middleware that validated it
    #     token && EasySsf::TokenClaims.new(issuer: token["iss"], subject: token["sub"],
    #                                       session_id: token["sid"], issued_at: Time.at(token["iat"]))
    #   }
    #
    # The middleware does not validate tokens itself: an extractor that reads the claims from
    # <tt>env["HTTP_AUTHORIZATION"]</tt> has to verify the token first.
    class RevocationMiddleware
      # The headers of the 503 a failing store is answered with.
      UNAVAILABLE_HEADERS = { "content-type" => "text/plain; charset=utf-8" }.freeze
      private_constant :UNAVAILABLE_HEADERS

      # +app+ is the application to guard, +store+ the TokenRevocationStore with the revocations.
      # +extract+ (or the block) reads the TokenClaims of the request from the Rack +env+, as left
      # there by the middleware that validated the token; +nil+ for a request without a token.
      # +logger+ is EasySsf.logger by default.
      def initialize(app, store:, extract: nil, logger: nil, &block)
        raise ArgumentError, "RevocationMiddleware takes extract: or a block, not both" if !extract.nil? && !block.nil?

        extract = block if extract.nil?
        raise ArgumentError, "RevocationMiddleware needs extract: or a block that responds to call" unless
          extract.respond_to?(:call)

        @app = app
        @store = store
        @extract = extract
        @logger = logger
      end

      # Answers 401 for a revoked token, 503 for a failing store, else calls the application.
      def call(env)
        claims = @extract.call(env)
        begin
          rejected = EasySsf.reject_if_revoked(@store, claims)
        rescue StandardError => e
          (@logger || EasySsf.logger).error { "revocation check failed: #{e.class.name}: #{e.message}" }
          return [503, UNAVAILABLE_HEADERS.dup, ["revocation check failed\n"]]
        end
        return @app.call(env) unless rejected

        (@logger || EasySsf.logger).debug { "Rejecting a revoked access token subject=#{claims&.subject}" }
        [401, { "www-authenticate" => REVOKED_WWW_AUTHENTICATE }, []]
      end
    end
  end
end
