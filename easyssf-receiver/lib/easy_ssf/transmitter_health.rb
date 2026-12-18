# frozen_string_literal: true

module EasySsf
  # The health of one transmitter, see Transmitter#health. The members, all keywords of +new+:
  #
  # +status+:: the HealthStatus.
  # +name+:: the name of the transmitter.
  # +issuer+:: its issuer.
  # +delivery+:: <tt>"push"</tt> or <tt>"poll"</tt>.
  # +metadata_resolved+:: whether the metadata was retrieved.
  # +jwks_uri+:: the JWK Set location from the metadata, +nil+ if unknown.
  # +stream_id+:: the identifier of the stream, once known.
  # +stream_registration+:: the state of the stream registration, +nil+ if the stream is neither
  #                         looked up nor managed.
  # +stream_registration_error+:: why the stream registration failed.
  # +last_poll_at+:: when the transmitter was last polled (a Time).
  # +last_successful_poll_at+:: when the transmitter was last polled successfully.
  # +poll_error+:: why the last poll failed.
  # +pending_acks+:: the number of acknowledgements and error reports waiting for the next poll
  #                  request.
  # +paused_until+:: until when the transmitter asked not to be polled.
  TransmitterHealth = Data.define(
    :status, :name, :issuer, :delivery, :metadata_resolved, :jwks_uri, :stream_id, :stream_registration,
    :stream_registration_error, :last_poll_at, :last_successful_poll_at, :poll_error, :pending_acks, :paused_until
  ) do
    def initialize(status:, name:, issuer:, delivery:, metadata_resolved: false, jwks_uri: nil, stream_id: nil,
                   stream_registration: nil, stream_registration_error: nil, last_poll_at: nil,
                   last_successful_poll_at: nil, poll_error: nil, pending_acks: 0, paused_until: nil)
      super
    end

    # The health as a JSON-ready Hash with the keys of the Go port, for a health endpoint. (+to_h+
    # is the Hash of the members.)
    def to_mapping
      health = {
        "status" => status.to_s, "name" => name, "issuer" => issuer, "delivery" => delivery,
        "metadataResolved" => metadata_resolved, "pendingAcks" => pending_acks
      }
      {
        "jwksUri" => jwks_uri, "streamId" => stream_id, "streamRegistration" => stream_registration,
        "streamRegistrationError" => stream_registration_error, "pollError" => poll_error
      }.each { |key, value| health[key] = value.to_s unless value.nil? || value.to_s.empty? }
      {
        "lastPollAt" => last_poll_at, "lastSuccessfulPollAt" => last_successful_poll_at,
        "pausedUntil" => paused_until
      }.each { |key, time| health[key] = time.utc.iso8601 unless time.nil? }
      health
    end
  end
end
