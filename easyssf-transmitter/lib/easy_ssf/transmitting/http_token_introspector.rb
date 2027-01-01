# frozen_string_literal: true

require "faraday"
require "jwt"
require "securerandom"
require "uri"

module EasySsf
  module Transmitting
    # Asks the introspection endpoint of an authorization server (RFC 7662, section 2.1): a
    # +POST+ of the token as a form, with the transmitter authenticated as a client of that
    # authorization server by its identifier and secret, in one of the ways of
    # ClientAuthentication. The token leaves the application with every call, and with most of
    # these ways the secret does too, so the endpoint has to be one with TLS: an +https+ URL,
    # unless it is one of +insecure_urls+, for development. A TokenIntrospector.
    class HttpTokenIntrospector
      include TokenIntrospector

      # RFC 7523, section 2.2.
      JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
      # RFC 7518, section 3.2: a key for HS256 has 256 bits or more.
      MIN_SECRET_SIZE_FOR_JWT = 32
      private_constant :JWT_BEARER, :MIN_SECRET_SIZE_FOR_JWT

      # +client+ is the Faraday::Connection, which must not follow redirects; +uri+ the
      # introspection endpoint; +client_id+ the client the transmitter is at the authorization
      # server and +client_secret+ its secret. +authentication+ is how the transmitter
      # authenticates, a ClientAuthentication, +client_secret_basic+ by default. +audience+ is
      # who a client assertion is for: the authorization server, which RFC 7523, section 3
      # leaves open how to name. Its issuer is what newer authorization servers expect, the URL
      # of its token endpoint or of this endpoint what older ones do; needed for
      # +client_secret_jwt+ only. +insecure_urls+ are the +http+ URLs that may be called;
      # +timeout+ is how long a call may take, in seconds; +clock+ the clock a client assertion
      # is dated by.
      #
      # Raises ArgumentError if the endpoint is no +https+ URL or has user information, the
      # identifier or the secret is empty, or +client_secret_jwt+ has no audience or a secret of
      # less than 32 bytes.
      def initialize(client, uri, client_id, client_secret, authentication: ClientAuthentication::CLIENT_SECRET_BASIC,
                     audience: nil, insecure_urls: [], timeout: 10, clock: nil)
        if Claims.blank?(client_id) || Claims.blank?(client_secret)
          raise ArgumentError, "client_id and client_secret must not be empty"
        end
        raise ArgumentError, "the introspection endpoint must not have user information" if Uris.user_information?(uri)
        unless insecure_urls.include?(uri) || uri.to_s.match?(%r{\Ahttps://[^/?#]+}i)
          raise ArgumentError, "the introspection endpoint must be an https URL"
        end

        @authentication = ClientAuthentication.of(authentication)
        if @authentication.equal?(ClientAuthentication::CLIENT_SECRET_JWT)
          raise ArgumentError, "audience must not be empty for client_secret_jwt" if Claims.blank?(audience)
          if client_secret.bytesize < MIN_SECRET_SIZE_FOR_JWT
            raise ArgumentError, "the client secret must have 32 bytes or more for client_secret_jwt"
          end
        end
        @client = client
        @uri = uri
        @client_id = client_id
        @client_secret = client_secret
        @audience = audience
        @timeout = timeout
        @clock = clock || -> { Time.now.utc }
        freeze
      end

      # The introspection response for the token.
      #
      # Raises IntrospectionError if the endpoint did not answer, answered with another status
      # than 200 (RFC 7662, section 2.3), or not with a JSON object.
      def call(token)
        where = Uris.for_message(@uri)
        begin
          response = post(token)
        rescue StandardError => e
          raise IntrospectionError, "The introspection endpoint #{where} did not answer: #{Uris.reason_of(e)}"
        end
        # RFC 7662, section 2.2: a token that is not known is answered with 200 as well;
        # everything else is a fault of the call, section 2.3
        unless response.status == 200
          raise IntrospectionError, "The introspection endpoint #{where} answered with status #{response.status}"
        end

        begin
          Claims.parse(response.body.to_s)
        rescue ArgumentError
          raise IntrospectionError, "The introspection endpoint #{where} did not answer with a JSON object"
        end
      end

      # Never the secret.
      def inspect
        "#<#{self.class.name} #{Uris.for_message(@uri).inspect} client_id=#{@client_id.inspect}>"
      end

      private

      def post(token)
        form = { "token" => token, "token_type_hint" => "access_token" }
        authorization = nil
        case @authentication
        when ClientAuthentication::CLIENT_SECRET_BASIC
          # RFC 6749, section 2.3.1: both are form-encoded before they are joined
          pair = "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
          authorization = "Basic #{[pair].pack("m0")}"
        when ClientAuthentication::CLIENT_SECRET_POST
          form["client_id"] = @client_id
          form["client_secret"] = @client_secret
        else
          form["client_assertion_type"] = JWT_BEARER
          form["client_assertion"] = assertion
        end
        @client.post(@uri) do |request|
          request.headers["Accept"] = "application/json"
          request.headers["Content-Type"] = "application/x-www-form-urlencoded"
          request.headers["Authorization"] = authorization unless authorization.nil?
          request.options.timeout = @timeout
          request.body = URI.encode_www_form(form)
        end
      end

      # RFC 7523, section 3: the client as issuer and subject, the authorization server as
      # audience, good for a minute and for one use (+jti+); signed with the secret (OpenID
      # Connect Core 1.0, section 9, +client_secret_jwt+).
      def assertion
        now = @clock.call.to_i
        claims = { "iss" => @client_id, "sub" => @client_id, "aud" => @audience,
                   "jti" => SecureRandom.urlsafe_base64(16), "iat" => now, "exp" => now + 60 }
        JWT.encode(claims, @client_secret, "HS256")
      end
    end
  end
end
