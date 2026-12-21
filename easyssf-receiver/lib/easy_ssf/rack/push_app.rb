# frozen_string_literal: true

module EasySsf
  module Rack
    # The push endpoint as a Rack application, for any Rack server or framework: mount it at the
    # push endpoint path (<tt>/ssf/push</tt> by default). +POST+ with the SET as body
    # (<tt>application/secevent+jwt</tt>), any other method is answered with 405. The
    # +Authorization+ header is checked before the body is read where the endpoint can tell the
    # expected one without the SET (PushHandler#authenticate); the body is read up to one byte
    # beyond EasySsf::MAX_SET_SIZE; the response carries the status of
    # PushHandler#handle and, with an error document, the +content-type+ and +content-language+
    # headers of RFC 8935. The counterpart of +push_app+ (ASGI) and +push_wsgi_app+ (WSGI) of the
    # Python port; no runner is needed, the SET is handled on the thread of the request.
    #
    #   run EasySsf::Rack::PushApp.new(receiver.push_handler)                    # config.ru
    #   mount EasySsf::Rack::PushApp.new(receiver.push_handler), at: "/ssf/push" # Rails routes
    #
    # Safe for concurrent use.
    class PushApp
      METHOD_NOT_ALLOWED = 405
      # One byte beyond the limit: no more is needed to reject the request, and a transmitter
      # cannot make the endpoint buffer anything it likes.
      READ_LIMIT = MAX_SET_SIZE + 1
      private_constant :METHOD_NOT_ALLOWED, :READ_LIMIT

      # The PushHandler the requests go to.
      attr_reader :push_handler

      # +push_handler+ is a PushEndpoint: the endpoint for all transmitters,
      # <tt>receiver.push_handler</tt>, or the one of a single transmitter,
      # <tt>receiver.push_handler_for(name)</tt>; or anything that responds to
      # <tt>handle(authorization_header, body)</tt> and returns a PushResponse. One that responds
      # to <tt>authenticate(authorization_header)</tt> as well is asked before the body is read.
      def initialize(push_handler)
        raise ArgumentError, "a push handler responds to handle, #{push_handler.class.name} does not" unless
          push_handler.respond_to?(:handle)

        @push_handler = push_handler
      end

      # Answers a request: <tt>[status, headers, [body]]</tt> with lowercase header names.
      def call(env)
        return respond(METHOD_NOT_ALLOWED, { "allow" => "POST" }, "") unless env["REQUEST_METHOD"] == "POST"

        authorization = env["HTTP_AUTHORIZATION"]
        # before the body is read: a caller without the expected header does not make the
        # endpoint read up to MAX_SET_SIZE
        response = @push_handler.authenticate(authorization) if @push_handler.respond_to?(:authenticate)
        response = @push_handler.handle(authorization, read_body(env)) if response.nil?
        content = response.body_bytes
        return respond(response.status, {}, "") if content.nil?

        respond(response.status,
                { "content-type" => PUSH_CONTENT_TYPE, "content-language" => PUSH_CONTENT_LANGUAGE }, content)
      end

      def inspect
        "#<#{self.class.name} #{@push_handler.inspect}>"
      end

      private

      # The body of the request, at most READ_LIMIT bytes of it: the +CONTENT_LENGTH+ bounds the
      # read further if the request has one, and the rest of a larger body is left unread.
      def read_body(env)
        input = env["rack.input"]
        return "".b if input.nil? # Rack 3: a request without a body may have no input

        length = content_length(env)
        wanted = length.positive? ? [length, READ_LIMIT].min : READ_LIMIT
        body = String.new(capacity: [wanted, 16 * 1024].min, encoding: Encoding::BINARY)
        # an input may return less than asked for; never ask for more than is still wanted
        while body.bytesize < wanted
          chunk = input.read(wanted - body.bytesize)
          break if chunk.nil? || chunk.empty?

          body << chunk.b
        end
        body
      end

      def content_length(env)
        Integer(env["CONTENT_LENGTH"].to_s, 10)
      rescue ArgumentError
        0
      end

      def respond(status, headers, content)
        headers["content-length"] = content.bytesize.to_s
        [status, headers, [content]]
      end
    end
  end
end
