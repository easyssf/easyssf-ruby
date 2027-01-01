# frozen_string_literal: true

require "ipaddr"

module EasySsf
  # What the issuer of a transmitter and the endpoints it publishes must look like. SSF requires
  # https and an issuer without query or fragment. Loopback addresses (localhost, 127.0.0.1, ::1)
  # may use http, so that a transmitter on the developer's machine works; +allow_insecure_http+
  # extends that to every host, for test setups only: the metadata of the transmitter decides
  # where keys come from, and without TLS anyone on the path can change it.
  #
  #   UriPolicy.new                              # https, http on loopback
  #   UriPolicy.new(allow_insecure_http: true)   # for development only
  UriPolicy = Data.define(:allow_insecure_http) do
    # Whether the URL uses plain http.
    def self.insecure?(url)
      Internal.uri_or_nil(url)&.scheme&.downcase == "http"
    end

    # Whether the host of the URL is a loopback address: +localhost+ and its subdomains
    # (RFC 6761, section 6.3), or a loopback IP address (<tt>127.0.0.0/8</tt>, <tt>::1</tt>). A
    # host name that merely starts with <tt>127.</tt>, such as <tt>127.attacker.example</tt>, is
    # not one: it resolves wherever its owner points it, so it does not earn the exemption from
    # https.
    def self.loopback?(url)
      Uris.loopback?(url.to_s)
    end

    # Whether the URLs have the same scheme, host and effective port, the port being 443 for https
    # and 80 for http when none is given (RFC 6454, section 4). A value that is not a URL has no
    # origin.
    def self.same_origin?(a, b)
      first = Internal.uri_or_nil(a)
      second = Internal.uri_or_nil(b)
      return false if first.nil? || second.nil?

      first.scheme.to_s.downcase == second.scheme.to_s.downcase &&
        first.hostname.to_s.downcase == second.hostname.to_s.downcase &&
        effective_port(a) == effective_port(b)
    end

    # The port of the URL (an Integer), the default of its scheme if none is given, +nil+ if the
    # scheme is neither https nor http and the URL names no port. (A String, and <tt>""</tt> for
    # none, in the Python and Go ports.)
    def self.effective_port(url)
      uri = Internal.uri_or_nil(url)
      return nil if uri.nil?

      explicit = url.to_s[%r{\A[^:/?#]+://[^/?#]*:([0-9]+)(?=[/?#]|\z)}, 1]
      return explicit.to_i unless explicit.nil?

      case uri.scheme.to_s.downcase
      when "https" then 443
      when "http" then 80
      end
    end

    # +allow_insecure_http+ accepts +http+ on hosts other than loopback. For development only.
    def initialize(allow_insecure_http: false)
      super(allow_insecure_http: allow_insecure_http ? true : false)
    end

    # Checks the issuer of a transmitter and returns it parsed (a URI).
    #
    # Raises UriPolicyError if the issuer is not an absolute https URL (http on loopback) without
    # query, fragment or user information. The issuer is of the configuration of the
    # application: the message names it, without what may be a secret (Uris.for_message).
    def check_issuer(issuer)
      uri = EasySsf.parse_absolute(issuer, "transmitter issuer")
      if uri.query || uri.fragment
        raise UriPolicyError, "transmitter issuer must not have a query or fragment: #{Uris.for_message(issuer)}"
      end
      if Uris.user_information?(issuer.to_s)
        # nothing of SSF logs in with a password in a URL: an issuer names a transmitter
        raise UriPolicyError, "transmitter issuer must not have user information: #{Uris.for_message(issuer)}"
      end

      check_scheme(uri, issuer, "transmitter issuer", named: true)
      uri
    end

    # Checks an endpoint of the transmitter: its metadata, JWK Set, stream management or poll
    # endpoint. +description+ says what the endpoint is, for the message.
    #
    # Raises UriPolicyError if the endpoint is not an absolute URL without fragment and without
    # user information whose scheme passes the policy. The message says what is wrong and does
    # not name the URL: an endpoint the transmitter provides may hold a token.
    def check_endpoint(url, description)
      uri = EasySsf.parse_absolute(url, description)
      raise UriPolicyError, "#{description} must not have a fragment" if uri.fragment
      # a poll and the stream management are authorized with an access token
      raise UriPolicyError, "#{description} must not have user information" if Uris.user_information?(url.to_s)

      check_scheme(uri, url, description)
      nil
    end

    # Decides whether a redirect of a call to the transmitter is followed: only within the origin
    # of the request that was redirected, the same scheme, host and port (credentials and headers
    # must not leave the transmitter, and another port is another service), only where the scheme
    # passes the policy, and at most MAX_REDIRECTS times. Every call to a transmitter applies it;
    # Faraday is never asked to follow redirects itself.
    #
    # +target+ is the +Location+ the transmitter redirected to, resolved; +original+ the URL of
    # the request that was redirected first; +followed+ how many redirects of this call were
    # followed already.
    #
    # Raises UriPolicyError if the redirect is not followed.
    def check_redirect(target, original, followed: 0)
      if followed >= MAX_REDIRECTS
        raise UriPolicyError, "the SSF transmitter redirected more than #{MAX_REDIRECTS} times"
      end
      unless self.class.same_origin?(target, original)
        raise UriPolicyError, "the SSF transmitter redirected to another origin, which is not followed"
      end

      check_endpoint(target, "the redirect target")
    end

    private

    def check_scheme(uri, url, description, named: false)
      scheme = uri.scheme.downcase
      return if scheme == "https" || (scheme == "http" && (allow_insecure_http || self.class.loopback?(url)))

      raise UriPolicyError, "#{description} must use https#{": #{Uris.for_message(url)}" if named}"
    end
  end
end
