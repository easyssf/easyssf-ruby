# frozen_string_literal: true

require "ipaddr"

module EasySsf
  # What both sides ask of a URL before they call it or publish it, and what of a URL and of an
  # exception goes into a message. The port of +SsfUris+ of the Java library.
  module Uris
    LEFT_OUT = "(left out)"
    REST_LEFT_OUT = " (the rest of the URL is left out)"
    PARTS = %r{\A(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)}
    private_constant :LEFT_OUT, :REST_LEFT_OUT, :PARTS

    # The directories of the easyssf libraries, by which reason_of tells an exception easyssf
    # made. The entry point of every gem adds its own.
    @roots = []
    @roots_lock = Mutex.new

    class << self
      # A URL as a message, a log line or what shows the state of an application may have it:
      # scheme, host, port and path, and that the rest is left out. A transmitter may put a token
      # into the query of its poll endpoint, and a URL may carry user information: neither is for
      # a log. For text that is a URL, is meant to be one, or is something else, a value of a
      # configuration that is refused for not being a URL for instance: text that has nothing of
      # a URL is returned as it is, what is no URL with a host is cut before its query, and not
      # shown at all if it has user information. +nil+ is <tt>"nil"</tt>.
      def for_message(url)
        return "nil" if url.nil?

        url = url.to_s
        scheme, netloc, host, port, path = split(url)
        if !host.nil? && !host.empty? && !url.match?(/[[:space:]]/)
          shown = scheme.nil? ? +"" : "#{scheme}://"
          shown << (host.include?(":") ? "[#{host}]" : host)
          shown << ":#{port}" unless port.nil?
          shown << path
          cut = url.include?("?") || url.include?("#") || netloc.include?("@")
          return cut ? shown + REST_LEFT_OUT : shown
        end
        without_a_host(url)
      end

      # Whether a URL has user information (RFC 3986, section 3.2.1), a user or a password before
      # its host. Nothing of SSF logs in with a password in a URL: an issuer names a transmitter
      # or an authorization server, a push is authorized with the +authorization_header+ of the
      # stream (SSF 1.0, section 6.1.1), a poll and the stream management with an access token.
      # A URL that cannot be read has none that could be told.
      def user_information?(url)
        return false unless url.is_a?(String)

        _, netloc, = split(url)
        !netloc.nil? && netloc.include?("@")
      end

      # What an exception has to say in a message that is stored or shown, the last error of a
      # poll in the health of an application for instance. An exception of easyssf says it with
      # its message, which is written here and names a URL without what may be a secret. Any
      # other one is named by its type and no more: the message of an HTTP client, a parser or a
      # handler of the application is text of somebody else, which may quote a URL as it is, and
      # what such a text holds cannot be told for certain.
      #
      # An exception is one of easyssf if its class is one of the EasySsf module and easyssf made
      # it: where it was raised is the first place of its backtrace. An application can make an
      # exception of easyssf as well, in a store or a token provider of its own for instance, and
      # what it says there are its words; so is what an exception says that was never raised.
      def reason_of(error)
        return "unknown" if error.nil?

        name = type_name(error)
        message = error.message.to_s
        name.start_with?("EasySsf::") && !message.empty? && made_by_easyssf?(error) ? message : name
      end

      # The name of the class of an exception.
      def type_name(error)
        error.class.name || error.class.inspect
      end

      # Whether the host of the URL is a loopback address: +localhost+ and its subdomains (RFC
      # 6761, section 6.3), or a loopback IP address (<tt>127.0.0.0/8</tt>, <tt>::1</tt>). A host
      # name that merely starts with <tt>127.</tt>, such as <tt>127.attacker.example</tt>, is not
      # one: it resolves wherever its owner points it, so it does not earn the exemption from
      # https. A receiver accepts an +http+ issuer on a loopback address, and a transmitter may
      # have one.
      def loopback?(url)
        return false unless url.is_a?(String)

        _, _, host, = split(url)
        return false if host.nil? || host.empty?
        return true if host == "localhost" || host.end_with?(".localhost")
        # IPAddr would take a prefix length or a zone as well; a host with neither is an address
        return false unless host.match?(/\A[0-9a-f:.]+\z/)

        IPAddr.new(host).loopback?
      rescue IPAddr::Error
        false
      end

      # Adds a directory of an easyssf library, for reason_of. Not API: called by the entry point
      # of each gem.
      def library_root(directory) # :nodoc:
        @roots_lock.synchronize { @roots |= [File.expand_path(directory)] }
        nil
      end

      private

      # scheme, authority, host (in lower case, without brackets), port and path of a URL, as far
      # as it has them; host and port are +nil+ for an authority that cannot be read, a port that
      # is no number for instance.
      def split(url)
        scheme, netloc, path = PARTS.match(url)&.captures
        return [scheme, netloc, nil, nil, path.to_s] if netloc.nil?

        hostport = netloc.rpartition("@").last
        host, port =
          if hostport.start_with?("[")
            closing = hostport.index("]")
            return [scheme, netloc, nil, nil, path.to_s] if closing.nil?

            [hostport[1...closing], hostport[(closing + 1)..].delete_prefix(":")]
          else
            name, _, number = hostport.partition(":")
            [name, number]
          end
        return [scheme, netloc, nil, nil, path.to_s] unless port.match?(/\A[0-9]*\z/)

        [scheme, netloc, host.downcase, port.empty? ? nil : port.to_i, path.to_s]
      end

      def without_a_host(url)
        cut = [url.index("?"), url.index("#")].compact.min
        shown = cut.nil? ? url : url[0, cut]
        # user information, wherever a URL that cannot be parsed has it
        return LEFT_OUT if shown.include?("@")

        kind, colon, = shown.partition(":")
        if !colon.empty? && !kind.include?("/") && !shown.start_with?("http:", "https:")
          # not a URL with a host, a URN for instance: only what says of what kind it is
          return "#{kind}:#{LEFT_OUT}"
        end

        cut.nil? ? shown : shown + REST_LEFT_OUT
      end

      def made_by_easyssf?(error)
        path = error.backtrace_locations&.first&.absolute_path || error.backtrace&.first.to_s.sub(/:\d+(:in .*)?\z/, "")
        return false if path.nil? || path.empty?

        path = File.expand_path(path)
        @roots_lock.synchronize { @roots.dup }.any? { |root| path == "#{root}.rb" || path.start_with?("#{root}/") }
      end
    end
  end
end
