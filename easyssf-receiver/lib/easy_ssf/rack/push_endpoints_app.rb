# frozen_string_literal: true

module EasySsf
  module Rack
    # A Rack application serving several push endpoints by the path of the request, what
    # Receiver#push_endpoints gives for <tt>easyssf.receiver.push.endpoints</tt>: with +shared+,
    # the default, the endpoint for all transmitters at the endpoint path; with
    # +per-transmitter+, an endpoint for every transmitter that delivers by push at the endpoint
    # path followed by its name, <tt>/ssf/push/default</tt> and <tt>/ssf/push/<name></tt>; with
    # +both+, all of them. Any other path is answered with 404, a name that is not the one of a
    # transmitter that pushes included. The paths are those of the whole application
    # (+SCRIPT_NAME+ and +PATH_INFO+), so the app is served at the root or mounted at the endpoint
    # path. The counterpart of +push_endpoints_app+ (ASGI) and +push_endpoints_wsgi_app+ (WSGI) of
    # the Python port.
    #
    #   map(receiver.push_endpoint_path) { run EasySsf::Rack.push_endpoints_app(receiver.push_endpoints) }
    #
    # Safe for concurrent use.
    class PushEndpointsApp
      NOT_FOUND = [404, { "content-length" => "0" }.freeze, [""].freeze].freeze
      private_constant :NOT_FOUND

      # The paths that are served.
      def paths
        @apps.keys
      end

      # +endpoints+ are the push endpoints by their path (a Hash), each a PushEndpoint.
      def initialize(endpoints)
        @apps = endpoints.to_h { |path, endpoint| [path.to_s, PushApp.new(endpoint)] }.freeze
      end

      # Answers a request with the endpoint of its path, with 404 if there is none.
      def call(env)
        path = env["PATH_INFO"].to_s
        # a mounted application has the mount point in SCRIPT_NAME
        app = @apps["#{env["SCRIPT_NAME"]}#{path}"] || @apps[path]
        return [NOT_FOUND[0], NOT_FOUND[1].dup, [""]] if app.nil?

        app.call(env)
      end

      def inspect
        "#<#{self.class.name} #{paths.join(", ")}>"
      end
    end
  end
end
