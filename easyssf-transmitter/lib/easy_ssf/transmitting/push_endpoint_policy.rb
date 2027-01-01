# frozen_string_literal: true

module EasySsf
  # The transmitter, see <tt>easy_ssf/transmitting.rb</tt>.
  module Transmitting
    # Says whether the transmitter pushes to the URL a receiver names for its stream: asked with
    # the URL and the name of the receiver when a stream is created or its delivery changed, and
    # again right before every push. The +endpoint_url+ of a stream is chosen by its receiver
    # (RFC 8935, section 2), and the transmitter calls it.
    #
    # A duck type: anything that responds to +call+ with the two and returns +nil+ if the
    # transmitter pushes there and why not otherwise (a String) is a policy; the receiver is told
    # that with +invalid_request+. PushEndpointPolicy.standard is the default.
    module PushEndpointPolicy
      # What a URL does not hold as it is (RFC 3986, section 2).
      NO_URL_CHARACTER = /[\x00-\x20\x7f"<>\\^`{|}]|%(?![0-9A-Fa-f]{2})/
      SCHEME = /\A[A-Za-z][A-Za-z0-9+.-]*\z/
      PARTS = %r{\A([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?\z}m
      private_constant :NO_URL_CHARACTER, :SCHEME, :PARTS

      # A URL as its parts. +host+ is in lower case, +port+ the one it names or the one of its
      # scheme, +query+ +nil+ for none and <tt>""</tt> for an empty one.
      Url = Data.define(:scheme, :user_information, :host, :port, :path, :query, :fragment)
      private_constant :Url

      class << self
        # The default policy: an absolute +https+ URL with a host and without credentials, a
        # fragment or a path that names another place than it looks like (names_another_place?),
        # or such an +http+ URL that fits one of the given patterns (validate_patterns:
        # <tt>http://localhost:9001/*</tt>, <tt>http://*</tt> for any), for development. It does
        # not keep the transmitter from addresses inside its own network: an application that
        # has to, wraps it.
        #
        # Raises ArgumentError if one of the patterns is none.
        def standard(insecure_urls = [])
          insecure_urls = insecure_urls.to_a.dup.freeze
          validate_patterns(insecure_urls)
          lambda do |endpoint_url, _receiver|
            url = split(endpoint_url)
            next "delivery.endpoint_url must be an absolute URL" if url.nil? || endpoint_url.match?(/[[:space:]]/)
            if url.user_information || url.fragment
              next "delivery.endpoint_url must have neither credentials nor a fragment"
            end
            if names_another_place?(url.path)
              next "delivery.endpoint_url must not have a path with dot segments or a backslash"
            end
            next nil if url.scheme == "https"
            next nil if url.scheme == "http" && matches_pattern?(insecure_urls, endpoint_url)

            "delivery.endpoint_url must be an https URL"
          end
        end

        # Whether a path has a segment that a server or a client may read as another place than
        # the path looks like (RFC 3986, section 5.2.4): <tt>.</tt> and <tt>..</tt>, wherever
        # they are and also at the end, a dot that is percent-encoded, and a backslash, which
        # some take for a slash, as it is or percent-encoded.
        def names_another_place?(path)
          lower = path.downcase
          path.include?("/../") || path.end_with?("/..") || path.include?("/./") || path.end_with?("/.") ||
            lower.include?("%2e") || path.include?("\\") || lower.include?("%5c")
        end

        # Checks patterns for the URLs a transmitter may push to. A pattern is one of three:
        #
        # - a URL with scheme, host and path, which a push endpoint has to be exactly:
        #   <tt>https://receiver.example/ssf/push</tt>;
        # - such a URL without a query, followed by <tt>*</tt>, which a push endpoint has to
        #   begin with: <tt>https://receiver.example/ssf/*</tt>. Scheme, host and port are always
        #   the ones of the pattern; there is no wildcard for a part of a host. It is the path
        #   that is compared, so the query of the endpoint is whatever the receiver chose;
        # - a scheme followed by <tt>://*</tt>, for every URL of that scheme: <tt>http://*</tt>.
        #   It says nothing about where, so it is for development.
        #
        # Raises ArgumentError if one of them is no pattern, or one no push endpoint fits: with a
        # query before its <tt>*</tt>, or with a path that names another place than it looks
        # like.
        def validate_patterns(patterns)
          patterns.each { |pattern| validate_pattern(pattern) }
          nil
        end

        # Whether the URL fits one of the patterns, which validate_patterns passed; +false+ for
        # no patterns, and for a URL that names another place than it looks like.
        def matches_pattern?(patterns, endpoint_url)
          endpoint = split(endpoint_url)
          return false if endpoint.nil? || endpoint.user_information || endpoint.fragment
          return false if NO_URL_CHARACTER.match?(endpoint_url) || names_another_place?(endpoint.path)

          path_and_query = endpoint.path + (endpoint.query.nil? ? "" : "?#{endpoint.query}")
          patterns.any? do |pattern|
            scheme = any_of_scheme(pattern)
            next scheme == endpoint.scheme unless scheme.nil?

            prefix = pattern.end_with?("*")
            allowed = split(prefix ? pattern[0...-1] : pattern)
            next false if allowed.nil? || [allowed.scheme, allowed.host, allowed.port] !=
                                          [endpoint.scheme, endpoint.host, endpoint.port]

            allowed_path = allowed.path + (allowed.query.nil? ? "" : "?#{allowed.query}")
            prefix ? endpoint.path.start_with?(allowed_path) : path_and_query == allowed_path
          end
        end

        private

        # The scheme of a pattern for every URL of a scheme, in lower case; +nil+ for another
        # pattern.
        def any_of_scheme(pattern)
          pattern.end_with?("://*") && SCHEME.match?(pattern[0...-4]) ? pattern[0...-4].downcase : nil
        end

        def validate_pattern(pattern)
          raise ArgumentError, "a push endpoint pattern must not be empty" if Claims.blank?(pattern)
          return unless any_of_scheme(pattern).nil?

          prefix = pattern.end_with?("*")
          text = prefix ? pattern[0...-1] : pattern
          url = split(text)
          if url.nil? || NO_URL_CHARACTER.match?(text)
            raise ArgumentError, "the push endpoint pattern is no URL: #{Uris.for_message(pattern)}"
          end
          if text.include?("*") || url.user_information || url.fragment || !url.path.start_with?("/")
            raise ArgumentError,
                  "a push endpoint pattern is a URL with scheme, host and path, with * at its end at most, or a " \
                  "scheme followed by ://*: #{Uris.for_message(pattern)}"
          end
          # what a prefix is compared with is the path of an endpoint, which has no query: a
          # prefix with one would fit no endpoint
          if prefix && !url.query.nil?
            raise ArgumentError,
                  "a push endpoint pattern that ends with * has no query, as it is the path an endpoint has to " \
                  "begin with: #{Uris.for_message(pattern)}"
          end
          # a prefix that ends with a dot still stands for names such as .well-known
          return unless names_another_place?(prefix ? "#{url.path}x" : url.path)

          raise ArgumentError,
                "the push endpoint pattern has a path that no push endpoint may use: #{Uris.for_message(pattern)}"
        end

        # The parts of an absolute URL with a host, +nil+ for anything else.
        def split(url)
          scheme, authority, path, query, fragment = PARTS.match(url.to_s)&.captures
          return nil if scheme.nil?

          user_information, at, hostport = authority.rpartition("@")
          host, port = host_and_port(hostport)
          return nil if host.nil? || host.empty?

          port ||= scheme.casecmp?("http") ? 80 : 443
          Url.new(scheme: scheme.downcase, user_information: at.empty? ? nil : user_information, host: host.downcase,
                  port: port, path: path, query: query&.delete_prefix("?"), fragment: fragment)
        end

        def host_and_port(hostport)
          if hostport.start_with?("[")
            closing = hostport.index("]")
            return [nil, nil] if closing.nil?

            host = hostport[0..closing]
            port = hostport[(closing + 1)..].delete_prefix(":")
          else
            host, _, port = hostport.partition(":")
          end
          return [nil, nil] unless port.match?(/\A[0-9]*\z/)

          [host, port.empty? ? nil : port.to_i]
        end
      end
    end

    # Refuses an issuer that URLs must not be built from: one that is no absolute +https+ URL
    # (+http+ on a loopback address, for a transmitter on the machine of a developer), has no
    # host, or has a query or a fragment (RFC 8414, section 2; SSF 1.0, section 7.2), or user
    # information. +what+ names it in the message, which does not quote it.
    #
    # Raises ArgumentError with what is wrong.
    def self.check_issuer(issuer, what = "the issuer")
      raise ArgumentError, "#{what} is not a URL" unless issuer.is_a?(String)
      raise ArgumentError, "#{what} must not contain whitespace" if issuer.match?(/[[:space:]]/)

      scheme, authority = %r{\A([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)}.match(issuer)&.captures
      host = authority.to_s.rpartition("@").last
      raise ArgumentError, "#{what} must be an absolute URL with a host" if scheme.nil? || host.sub(/:[0-9]*\z/,
                                                                                                    "").empty?
      raise ArgumentError, "#{what} must not have a query or a fragment" if issuer.include?("?") || issuer.include?("#")
      raise ArgumentError, "#{what} must not have credentials" if Uris.user_information?(issuer)
      return if scheme.casecmp?("https") || (scheme.casecmp?("http") && Uris.loopback?(issuer))

      raise ArgumentError, "#{what} must be an https URL"
    end
  end
end
