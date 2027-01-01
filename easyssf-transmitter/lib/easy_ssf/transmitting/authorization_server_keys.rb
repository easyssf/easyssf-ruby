# frozen_string_literal: true

require "faraday"

module EasySsf
  module Transmitting
    # The keys of an authorization server, from the +jwks_uri+ of its metadata (RFC 8414, section
    # 3) or from a given +jwks_uri+, fetched when first needed and again for a +kid+ that is not
    # among them, at most every 30 seconds. What a JwtAccessTokenAuthenticator takes as +keys+.
    #
    # The metadata and the keys are fetched over +https+ only, unless the URL is one of
    # +insecure_urls+, for development; and an issuer without a host, or with a query or a
    # fragment, is refused before any URL is built from it (RFC 8414, section 2). The metadata
    # has to name the issuer it was asked for (section 3.3). Safe for concurrent use.
    class AuthorizationServerKeys
      KEY_REFRESH = 30
      private_constant :KEY_REFRESH

      # +issuer+ is the issuer of the authorization server, +client+ the Faraday::Connection,
      # which must not follow redirects; +jwks_uri+ where the keys are, to skip the metadata;
      # +insecure_urls+ the +http+ URLs that may be called, each exactly.
      #
      # Raises ArgumentError if the issuer or the +jwks_uri+ is refused.
      def initialize(issuer, client, jwks_uri: nil, insecure_urls: [])
        @insecure = insecure_urls.to_a.dup.freeze
        what = "the issuer of the authorization server"
        if @insecure.include?(issuer)
          # an issuer names an authorization server, nothing logs in with it
          raise ArgumentError, "#{what} must not have user information" if Uris.user_information?(issuer)
          unless issuer.match?(%r{\A[A-Za-z][A-Za-z0-9+.-]*://[^/?#]+[^?#]*\z})
            raise ArgumentError, "#{what} must have a host and no query or fragment"
          end
        else
          Transmitting.check_issuer(issuer, what)
        end
        @issuer = issuer
        @client = client
        @jwks_uri = Claims.blank?(jwks_uri) ? nil : jwks_uri
        check_url(@jwks_uri, "jwks_uri") unless @jwks_uri.nil?
        @lock = Mutex.new
        @keys = nil
        @fetched_at = nil
      end

      # <tt>/.well-known/oauth-authorization-server</tt> between the host and the path of the
      # issuer (RFC 8414, section 3).
      def metadata_url
        origin, path = %r{\A([^:]+://[^/]*)(.*)\z}.match(@issuer).captures
        "#{origin}/.well-known/oauth-authorization-server#{path.sub(%r{/+\z}, "")}"
      end

      # The keys, an Array of JWKs (Hashes); fetched again with +refresh+ unless they were
      # fetched less than 30 seconds ago.
      #
      # Raises InvalidTokenError if they cannot be had: a token cannot be verified then.
      def call(refresh)
        @lock.synchronize do
          fresh = !@fetched_at.nil? && monotonic - @fetched_at < KEY_REFRESH
          next @keys if !@keys.nil? && (!refresh || fresh)

          @jwks_uri ||= jwks_uri_of_the_metadata
          keys = get(@jwks_uri, "the keys")["keys"]
          raise InvalidTokenError, "the keys of the authorization server are no JWK Set" unless keys.is_a?(Array)

          @fetched_at = monotonic
          @keys = keys.grep(Hash).freeze
        end
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} issuer=#{@issuer.inspect}>"
      end

      private

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def check_url(url, what)
        if Uris.user_information?(url)
          raise ArgumentError, "#{what} of the authorization server must not have user information"
        end
        return if @insecure.include?(url)
        return if url.match?(%r{\Ahttps://[^/?#]+}i)

        raise ArgumentError, "#{what} of the authorization server must be an https URL"
      end

      def jwks_uri_of_the_metadata
        metadata = get(metadata_url, "the metadata")
        if metadata["issuer"] != @issuer
          raise InvalidTokenError, "the metadata of the authorization server names another issuer"
        end

        jwks_uri = metadata["jwks_uri"]
        unless jwks_uri.is_a?(String)
          raise InvalidTokenError,
                "the metadata of the authorization server has no jwks_uri"
        end

        begin
          check_url(jwks_uri, "jwks_uri")
        rescue ArgumentError => e
          raise InvalidTokenError, e.message
        end
        jwks_uri
      end

      # The messages name neither the URL, which for the keys is one the authorization server
      # provides, nor what the HTTP client or the parser says, which may quote it: text of
      # somebody else is named by its class.
      def get(url, what)
        begin
          response = @client.get(url) { |request| request.headers["Accept"] = "application/json" }
        rescue StandardError => e
          raise InvalidTokenError, "could not read #{what} of the authorization server: #{Uris.reason_of(e)}"
        end
        raise InvalidTokenError, "the authorization server answered #{response.status} for #{what}" unless
          response.status == 200

        begin
          Claims.parse(response.body.to_s)
        rescue ArgumentError
          raise InvalidTokenError, "#{what} of the authorization server is no JSON object"
        end
      end
    end
  end
end
