# frozen_string_literal: true

require "json"
require "sinatra/base"

module ScimProvisioning
  # The HTTP API of the application on Sinatra: the mirrored directory at <tt>/users</tt> and,
  # with the demo, the API of the DemoScimProvider under <tt>/demo/scim</tt>, a tiny stand-in
  # for the <tt>/Users</tt> endpoint of a SCIM server. Each request there changes a user and
  # transmits the SCIM Event about it, which the receiver of this application mirrors into
  # <tt>/users</tt> on its next poll. Every response is the SET transmitted, so that the event
  # is visible next to its cause. See <tt>example-scim-provisioning.http</tt>.
  #
  # ScimProvisioning.build makes a subclass with the +directory+ and the +demo+ of one
  # application as settings.
  class Api < Sinatra::Base
    DEMO = Config::DEMO_PATH
    private_constant :DEMO

    set :directory, nil
    set :demo, nil
    # JSON answers for errors, not the HTML pages of the development environment
    set :show_exceptions, false
    # the example is reached under whatever name its host has
    set :host_authorization, { permitted_hosts: [] }

    before { content_type :json }
    not_found { json("error" => "not found") }

    helpers do
      def directory
        settings.directory
      end

      # The demo provider; without the demo its routes do not exist.
      def demo
        settings.demo || halt(404)
      end

      def json(value)
        JSON.generate(value)
      end

      # The body of the request, a JSON object.
      def json_body
        EasySsf::Claims.parse(request.body&.read.to_s)
      rescue EasySsf::Claims::ParseError => e
        halt 400, json("error" => "the body is not a JSON object: #{e.message}")
      end

      def user_uri
        "/Users/#{params[:id]}"
      end

      # The paths of the Operations of a PatchOp, what a notice says about it.
      def paths_of(patch_op)
        Array(patch_op["Operations"]).grep(Hash).flat_map do |operation|
          path = EasySsf::Claims.string_member(operation, "path")
          next [path] unless path.nil?

          operation["value"].is_a?(Hash) ? operation["value"].keys : []
        end
      end
    end

    # -- the mirrored directory --------------------------------------------------------------------

    get("/users") { json(directory.all.map(&:as_json)) }

    get "/users/:id" do
      user = directory.find(params[:id]) || halt(404)
      json(user.as_json)
    end

    # -- the demo SCIM service provider: its API ---------------------------------------------------

    # Creates a user from its SCIM representation: feed:add and prov:create:full. The externalId
    # of the representation, if any, goes into the subject of the events.
    post "#{DEMO}/Users" do
      provider = demo
      user = json_body
      uri = DemoScimProvider.new_user_uri
      provider.narrate("POST #{DEMO}/Users: #{user["userName"] || uri} is created and joins the feed")
      set = provider.create(uri, EasySsf::Claims.string_member(user, "externalId"), user)
      headers "Location" => DEMO + uri
      status 201
      json(set)
    end

    # Replaces a user: prov:put:full.
    put "#{DEMO}/Users/:id" do
      provider = demo
      user = json_body
      provider.narrate("PUT #{DEMO}#{user_uri}: the user is replaced")
      json(provider.replace(user_uri, user))
    end

    # Modifies a user with a SCIM PatchOp: prov:patch:full, or with ?mode=notice a
    # prov:patch:notice that only names the paths of the operations.
    patch "#{DEMO}/Users/:id" do
      provider = demo
      patch_op = json_body
      if params[:mode] == "notice"
        provider.narrate("PATCH #{DEMO}#{user_uri}?mode=notice: the user is modified, reported without data")
        next json(provider.patch_notice(user_uri, paths_of(patch_op)))
      end
      provider.narrate("PATCH #{DEMO}#{user_uri}: the user is modified")
      json(provider.patch(user_uri, patch_op))
    end

    post "#{DEMO}/Users/:id/activate" do
      demo.narrate("POST #{DEMO}#{user_uri}/activate: the user is activated")
      json(demo.activate(user_uri))
    end

    post "#{DEMO}/Users/:id/deactivate" do
      demo.narrate("POST #{DEMO}#{user_uri}/deactivate: the user is deactivated")
      json(demo.deactivate(user_uri))
    end

    # Deletes a user: prov:delete.
    delete "#{DEMO}/Users/:id" do
      demo.narrate("DELETE #{DEMO}#{user_uri}: the user is deleted")
      json(demo.delete(user_uri))
    end

    # The SETs transmitted so far, oldest first, each as the compact JWT and its decoded claims.
    get("#{DEMO}/events") { json(demo.transmitted) }

    # The receiver has not registered its stream yet: there is nobody to transmit to.
    error DemoScimProvider::NotReadyError do |e|
      status 503
      json("error" => e.message)
    end
  end
end
