# frozen_string_literal: true

require "json"
require "securerandom"
require "sinatra/base"

module WiseTransmitter
  # The two endpoints of the application itself, on Sinatra, which publish.
  # WiseTransmitter.build makes a subclass with the +transmitter+ and the +trust_domain+ of one
  # application as settings.
  class Api < Sinatra::Base
    set :transmitter, nil
    set :trust_domain, nil
    # JSON answers for errors, not the HTML pages of the development environment
    set :show_exceptions, false
    # the example is reached under whatever name its host has
    set :host_authorization, { permitted_hosts: [] }

    before { content_type :json }

    helpers do
      def json(value)
        JSON.generate(value)
      end

      def refuse(status, message)
        halt status, json("error" => message)
      end

      # The members of an event as the body of the request has them, none for a body that is
      # empty.
      def members
        text = request.body.read.to_s
        text.strip.empty? ? {} : EasySsf::Claims.parse(text)
      rescue ArgumentError
        refuse(400, "The body must be a JSON object")
      end

      # The subject of an event, in the +uri+ format: a workload by its Workload Identifier, a
      # URI with the trust domain as its authority (WISE, "URI Format"), and a trust domain by
      # its origin, without a path (WISE, "Trust Domain Subject"). That is the trust domain the
      # event names, another one where a federation with it begins or ends, and the one of this
      # authority where the event names none. A deployment with SPIFFE writes
      # <tt>spiffe://trust.example.com/ns/production/sa/payment-service</tt> for a workload.
      def subject_of(event_type, workload, payload)
        own = settings.trust_domain
        return EasySsf::Subjects.uri("wimse://#{own}/workload/#{workload}") if event_type.about_a_workload?

        about = payload["trust_domain"]
        EasySsf::Subjects.uri("wimse://#{about.is_a?(String) ? about : own}")
      end

      # Publishes an event and returns the jti of the SETs: one for each stream that asked for
      # the event and follows the subject.
      def published(event, subject, txn = nil)
        settings.transmitter.publish(event, subject, txn: txn).queued.map(&:last)
      end
    end

    # A workload is disabled, and its credential is revoked with it: two events of different
    # types that have one cause, which their SETs say with the same +txn+ (WISE, "Correlating
    # Related Events"). +reason+ is +compromise+, +policy_violation+, +administrative+ or
    # +maintenance+.
    post "/workloads/:workload/disable" do
      reason = params[:reason] || "administrative"
      txn = SecureRandom.hex(16)
      disabled_type = Wise.named("workload-disabled")
      subject = subject_of(disabled_type, params[:workload], {})
      disabled = EasySsf::GenericEvent.builder(disabled_type.alias_name)
                                      .event_timestamp(Time.now)
                                      .initiating_entity(EasySsf::InitiatingEntity::ADMIN)
                                      .member("reason", reason)
                                      .build
      sets = published(disabled, subject, txn)
      # "the resulting credential cancellation is signaled separately through accompanying
      # credential-revoked events" (WISE, workload-disabled)
      revoked = EasySsf::GenericEvent.builder(Wise.named("credential-revoked").alias_name)
                                     .event_timestamp(Time.now)
                                     .member("credential_type", "wit")
                                     .member("credential_id", "jti:#{params[:workload]}-wit")
                                     .member("reason", reason == "compromise" ? "compromise" : "cessation")
                                     .build
      sets += published(revoked, subject, txn)
      json("subject" => subject, "txn" => txn, "sets" => sets)
    end

    # Any event of the profile, by its name: <tt>POST /events/credential-rotated</tt>, with
    # <tt>?workload=</tt> for an event about a workload, <tt>?txn=</tt> for what its SET has in
    # common with others of the same cause, and the members of the event as the profile names
    # them as the body; the time of the event is added.
    post "/events/:event" do
      name = params[:event]
      event_type = Wise.named(name) || refuse(404, "The WISE profile has no event #{name}")
      workload = params[:workload].to_s.strip
      if event_type.about_a_workload? && workload.empty?
        refuse(400, "#{name} is about a workload: name it with ?workload=")
      end
      payload = members
      missing = event_type.required.select { |member| payload[member].nil? }
      refuse(400, "#{name} needs #{missing.join(", ")}") unless missing.empty?

      # every WISE event says when it happened, in seconds (WISE, "Common Mandatory Claims"): a
      # member of the event, which is not the iat of its SET
      built = EasySsf::GenericEvent.builder(event_type.alias_name).members(payload).event_timestamp(Time.now).build
      subject = subject_of(event_type, workload, payload)
      txn = params[:txn].to_s.empty? ? nil : params[:txn]
      json("event" => event_type.alias_name, "subject" => subject, "sets" => published(built, subject, txn))
    end
  end
end
