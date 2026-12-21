# frozen_string_literal: true

module EasySsf
  # A ClientAssertionProvider that reads the assertion from a file, such as the projected service
  # account token of a Kubernetes pod (<tt>/var/run/secrets/tokens/<name></tt>). The file is read
  # for every token request, as the platform replaces the token before it expires.
  class FileClientAssertionProvider
    include ClientAssertionProvider

    # The file the assertion is read from, a String.
    attr_reader :path

    # +path+ is the file (a String or a Pathname), which holds the JWT and nothing else; it need
    # not exist yet.
    def initialize(path)
      @path = path.to_s.dup.freeze
      freeze
    end

    # The content of the file without surrounding whitespace.
    #
    # Raises IOError if the file cannot be read and ArgumentError if it is empty.
    def client_assertion
      begin
        content = File.read(@path, encoding: Encoding::UTF_8)
      rescue SystemCallError, IOError => e
        raise IOError, "could not read the client assertion from #{@path}: #{e.message}"
      end
      assertion = content.strip
      raise ArgumentError, "the client assertion file #{@path} is empty" if assertion.empty?

      assertion
    end

    # The file, never its content.
    def inspect
      "#<#{self.class.name} #{@path.inspect}>"
    end
  end
end
