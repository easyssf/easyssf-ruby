# frozen_string_literal: true

module EasySsf
  # Where a transmitter publishes its metadata (SSF 1.0, section 7.2).
  WELL_KNOWN_PATH = "/.well-known/ssf-configuration"

  # The metadata locations of an issuer. SSF 1.0 (section 7.2) inserts
  # <tt>/.well-known/ssf-configuration</tt> between the host and the path of the issuer.
  # Transmitters that grew out of OpenID providers tend to append it to the issuer instead, so
  # that location is used as a fallback.
  #
  # Raises UriPolicyError if the issuer is not an absolute URL.
  def self.derive_metadata_urls(issuer)
    uri = parse_absolute(issuer, "transmitter issuer")
    # the authority as it is written, with its port
    authority = issuer.to_s[%r{\A[^:/?#]+://([^/?#]*)}, 1]
    base = "#{uri.scheme.downcase}://#{authority}"
    path = uri.path.to_s.sub(%r{/+\z}, "")
    ["#{base}#{WELL_KNOWN_PATH}#{path}", "#{base}#{path}#{WELL_KNOWN_PATH}"].uniq
  end

  # Resolves the TransmitterMetadata of the transmitter. The metadata is fetched on first use and
  # cached once it was retrieved successfully, so a receiver can start even when the transmitter
  # is not reachable.
  class MetadataResolver
    # The metadata does not fit; reported as one of the failures of #resolve.
    class InvalidMetadata < StandardError; end
    private_constant :InvalidMetadata

    # The issuer of the transmitter.
    attr_reader :issuer
    # The UriPolicy the resolver checks the metadata locations, the endpoints and the redirects
    # with.
    attr_reader :policy
    # The Faraday::Connection the metadata is fetched with.
    attr_reader :client
    # How long a fetch waits for the response, in seconds; DEFAULT_HTTP_TIMEOUT if +nil+.
    attr_accessor :timeout
    # Adds what the fetch needs, for example an API key; nothing if +nil+.
    attr_accessor :authorizer
    # How a failed fetch is tried again, a RetryOptions.
    attr_accessor :retry_options
    # The largest metadata document read, in bytes; MAX_RESPONSE_SIZE if +nil+.
    attr_accessor :max_response_size
    # What waits between two tries of a fetch (see EasySsf.retrying); <tt>Kernel#sleep</tt> if
    # +nil+.
    attr_accessor :sleep

    # +issuer+ is the issuer of the transmitter, +metadata_url+ where the metadata is published,
    # or +nil+ (or blank) for the locations derived from the issuer (EasySsf.derive_metadata_urls),
    # +client+ the Faraday::Connection the metadata is fetched with. The keywords: +policy+ is
    # what the metadata location, the endpoints and the redirects must look like (the strict
    # UriPolicy if +nil+), +logger+ where the resolver logs (EasySsf.logger if +nil+), +timeout+
    # how long a fetch waits for the response, +authorizer+ adds what the fetch needs,
    # +retry_options+ is how a failed fetch is tried again (not at all by default),
    # +max_response_size+ the largest metadata document read, and +sleep+ what waits between two
    # tries.
    #
    # Raises UriPolicyError if the issuer or the metadata URL is not acceptable to the policy.
    def initialize(issuer, metadata_url, client, policy: nil, logger: nil, timeout: nil, authorizer: nil,
                   retry_options: nil, max_response_size: nil, sleep: nil)
      @policy = policy || UriPolicy.new
      @policy.check_issuer(issuer)
      if Claims.blank?(metadata_url)
        @urls = EasySsf.derive_metadata_urls(issuer).freeze
      else
        @policy.check_endpoint(metadata_url, "transmitter metadata URL")
        @urls = [metadata_url].freeze
      end
      @issuer = issuer
      @client = client
      @logger = logger
      @timeout = timeout
      @authorizer = authorizer
      @retry_options = retry_options || RetryOptions.new
      @max_response_size = max_response_size
      @sleep = sleep
      @lock = Mutex.new # serializes the fetch
      @metadata = nil
      @warned = false
    end

    # The locations the metadata is looked up at, in order.
    def metadata_urls
      @urls.dup
    end

    # The metadata if it was retrieved already, without retrieving it; +nil+ otherwise.
    def resolved
      @metadata
    end

    # The metadata, fetched on first use. Concurrent callers wait for one fetch. +sleep+ waits
    # between two tries of this call instead of #sleep, for a caller that can be stopped.
    #
    # Raises TransmitterUnavailableError if the metadata could not be retrieved from any location.
    def resolve(sleep: nil)
      @lock.synchronize do
        next @metadata unless @metadata.nil?

        failures = []
        @urls.each do |url|
          metadata = fetch(url, sleep || @sleep || Kernel.method(:sleep))
          log.info { "Resolved SSF transmitter metadata transmitter=#{@issuer} url=#{Uris.for_message(url)}" }
          break @metadata = metadata
        rescue StandardError => e
          # the words of easyssf, the type of anything else: an HTTP client may quote the URL
          reason = Uris.reason_of(e)
          log.debug { "Could not resolve SSF transmitter metadata url=#{Uris.for_message(url)} error=#{reason}" }
          failures << "#{Uris.for_message(url)}: #{reason}"
        end
        next @metadata unless @metadata.nil?

        raise TransmitterUnavailableError, "could not resolve SSF transmitter metadata from #{failures.join("; ")}"
      end
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect} urls=#{@urls.inspect}>"
    end

    private

    def log
      @logger || EasySsf.logger
    end

    def fetch(url, sleep)
      body = EasySsf.get_json(
        @client, url,
        authorizer: @authorizer, policy: @policy, retry_options: @retry_options, timeout: @timeout,
        max_response_size: @max_response_size, endpoint: Endpoint::METADATA, sleep: sleep
      )
      begin
        claims = Claims.parse(body)
      rescue ArgumentError
        # what the parser says quotes what it stumbled over: text of the transmitter
        raise InvalidMetadata, "the metadata is not JSON"
      end
      if Claims.string_member(claims, "issuer") != @issuer
        # the issuer the metadata claims is text of somebody else and is not quoted
        raise InvalidMetadata,
              "the issuer of the SSF transmitter metadata does not match the configured transmitter issuer " \
              "#{Uris.for_message(@issuer)}"
      end
      metadata = TransmitterMetadata.new(@issuer, Claims.string_member(claims, "jwks_uri"), claims)
      check_endpoints(metadata)
      metadata
    end

    # The metadata controls where keys and stream operations come from, so its endpoints are held
    # to the same standard as the issuer.
    def check_endpoints(metadata)
      insecure = []
      {
        "jwks_uri" => metadata.jwks_uri,
        "configuration_endpoint" => metadata.configuration_endpoint,
        "status_endpoint" => metadata.status_endpoint,
        "add_subject_endpoint" => metadata.add_subject_endpoint,
        "remove_subject_endpoint" => metadata.remove_subject_endpoint,
        "verification_endpoint" => metadata.verification_endpoint
      }.each do |name, url|
        next if Claims.blank?(url)

        @policy.check_endpoint(url, "SSF transmitter metadata #{name}")
        # by what it is: the URL is one the transmitter provides
        insecure << name if UriPolicy.insecure?(url) && !UriPolicy.loopback?(url)
      end
      return if insecure.empty? || !@policy.allow_insecure_http || @warned

      @warned = true
      log.warn do
        "The SSF transmitter publishes endpoints without TLS, accepted because insecure http is allowed. " \
          "For development only transmitter=#{@issuer} endpoints=#{insecure.inspect}"
      end
    end
  end
end
