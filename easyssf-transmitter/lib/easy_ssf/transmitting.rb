# frozen_string_literal: true

require "easy_ssf"
require "easy_ssf/signing"

module EasySsf
  # A minimal SSF transmitter, in memory. **A proof of concept that is not published**: it is
  # built and tested with the project, its API may change in any release, and neither
  # +easyssf-core+ nor +easyssf-receiver+ depends on it. Its purpose is to use the types of
  # +easyssf-core+ from the producing side before easyssf 1.0 fixes them, and to be something
  # the receiver can be tested against. The port of +easyssf-transmitter+ of the Java library
  # and of the Python port, on the same terms.
  #
  # This file is the entry point of the +easyssf-transmitter+ gem and requires its files in
  # dependency order. The transmitter itself is Transmitting::Transmitter: the name
  # <tt>EasySsf::Transmitter</tt> is the one the receiver has for a transmitter it listens to.
  module Transmitting
  end
end

require_relative "transmitting/entry_status"
require_relative "transmitting/dead_letter_cause"
require_relative "transmitting/outbox_settings"
require_relative "transmitting/outbox_entry"
require_relative "transmitting/outbox_store"
require_relative "transmitting/in_memory_outbox"
require_relative "transmitting/stream"
require_relative "transmitting/stream_store"
require_relative "transmitting/in_memory_stream_store"
require_relative "transmitting/subject_store"
require_relative "transmitting/in_memory_subject_store"
require_relative "transmitting/push_endpoint_policy"
require_relative "transmitting/settings"
require_relative "transmitting/push_outcome"
require_relative "transmitting/push_result"
require_relative "transmitting/set_pusher"
require_relative "transmitting/http_set_pusher"
require_relative "transmitting/transmitter_lock"
require_relative "transmitting/local_transmitter_lock"
require_relative "transmitting/secret_context"
require_relative "transmitting/secret_store"
require_relative "transmitting/plain_secret_store"
require_relative "transmitting/receiver_access"
require_relative "transmitting/o_auth2"
require_relative "transmitting/receiver_registration"
require_relative "transmitting/receiver_registration_store"
require_relative "transmitting/in_memory_receiver_registration_store"
require_relative "transmitting/signing_keys"
require_relative "transmitting/subject_mapper"
require_relative "transmitting/identity_subject_mapper"
require_relative "transmitting/function_subject_mapper"
require_relative "transmitting/mapping_context"
require_relative "transmitting/suppress_reason"
require_relative "transmitting/push_metric_outcome"
require_relative "transmitting/transmitter_metrics"
require_relative "transmitting/noop_transmitter_metrics"
require_relative "transmitting/queued_set"
require_relative "transmitting/push_observation"
require_relative "transmitting/transmitter_observations"
require_relative "transmitting/noop_transmitter_observations"
require_relative "transmitting/transmitter_operation"
require_relative "transmitting/authorization_context"
require_relative "transmitting/access_denied_error"
require_relative "transmitting/outbox_administration"
require_relative "transmitting/stream_administration"
require_relative "transmitting/authenticated_receiver"
require_relative "transmitting/endpoint_request"
require_relative "transmitting/endpoint_response"
require_relative "transmitting/invalid_token_error"
require_relative "transmitting/receiver_authenticator"
require_relative "transmitting/any_of_authenticator"
require_relative "transmitting/fixed_token_authenticator"
require_relative "transmitting/authorization_server_keys"
require_relative "transmitting/dpop_proof_store"
require_relative "transmitting/in_memory_dpop_proof_store"
require_relative "transmitting/dpop_proof"
require_relative "transmitting/dpop_proof_verifier"
require_relative "transmitting/jwt_access_token_authenticator"
require_relative "transmitting/client_authentication"
require_relative "transmitting/introspection_error"
require_relative "transmitting/token_introspector"
require_relative "transmitting/http_token_introspector"
require_relative "transmitting/introspection_authenticator"
require_relative "transmitting/stream_management_error"
require_relative "transmitting/publication"
require_relative "transmitting/delivery"
require_relative "transmitting/transmitter"
require_relative "transmitting/endpoints"
require_relative "transmitting/rack_app"

# where the exceptions of the library are made, see EasySsf::Uris.reason_of
EasySsf::Uris.library_root(__dir__)
