# frozen_string_literal: true

require "json"
require "sinatra/base"

module ExampleTransmitter
  # The one endpoint of the application itself, on Sinatra. ExampleTransmitter.build makes a
  # subclass with the +transmitter+ of one application as a setting.
  class Api < Sinatra::Base
    set :transmitter, nil
    set :log, nil
    # JSON answers for errors, not the HTML pages of the development environment
    set :show_exceptions, false
    # the example is reached under whatever name its host has
    set :host_authorization, { permitted_hosts: [] }

    before { content_type :json }

    # Ends the session of a user, which is all this example does about it, and tells the
    # receivers: a session revoked event for the user and the session, published under a key
    # that names what happened, so that a request that is sent twice is one SET.
    post "/logout" do
      body = begin
        EasySsf::Claims.parse(request.body.read.to_s)
      rescue ArgumentError
        {}
      end
      user = body["user"].to_s
      session = body["session"].to_s
      halt 400, JSON.generate("error" => "user and session are required") if user.empty? || session.empty?

      transmitter = settings.transmitter
      event = EasySsf::Caep::Event.of(
        "CaepSessionRevoked", { "initiating_entity" => "user", "reason_admin" => { "en" => "The user logged out" } }
      )
      subject = EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(transmitter.issuer, user),
                                                  session: EasySsf::Subjects.opaque(session))
      publication = transmitter.publish(event, subject, idempotency_key: "logout-#{session}")
      settings.log&.info("Published the logout of #{user} to #{publication.queued.length} stream(s)")
      JSON.generate("txn" => publication.txn, "streams" => publication.queued.length,
                    "duplicates" => publication.duplicates.length)
    end
  end
end
