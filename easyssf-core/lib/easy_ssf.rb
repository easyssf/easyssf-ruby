# frozen_string_literal: true

# The vocabulary of the OpenID Shared Signals Framework: SETs, subjects, delivery methods, stream
# configuration, transmitter metadata, event types with aliases, and the typed CAEP, RISC and SCIM
# events. The port of +easyssf-core+ of the Java library.
#
# Everything lives in the EasySsf module, one constant per file as Zeitwerk would look for it:
# EasySsf::EventToken is <tt>easy_ssf/event_token.rb</tt>, EasySsf::Caep::Event is
# <tt>easy_ssf/caep/event.rb</tt>. This file is the entry point of the +easyssf-core+ gem and
# requires the files in dependency order. EasySsf::Signing (signing SETs, needs the jwt gem) is
# not loaded here: <tt>require "easy_ssf/signing"</tt>.
module EasySsf
end

require_relative "easy_ssf/version"
require_relative "easy_ssf/enum"
require_relative "easy_ssf/claims"
require_relative "easy_ssf/unicode"
require_relative "easy_ssf/uris"
require_relative "easy_ssf/error_code"
require_relative "easy_ssf/event_types"
require_relative "easy_ssf/event_family"
require_relative "easy_ssf/event_family_settings"
require_relative "easy_ssf/settings_error"
require_relative "easy_ssf/settings"
require_relative "easy_ssf/delivery_method"
require_relative "easy_ssf/profile"
require_relative "easy_ssf/spec_version"
require_relative "easy_ssf/transmitter_metadata"
require_relative "easy_ssf/stream_status_value"
require_relative "easy_ssf/stream_state"
require_relative "easy_ssf/stream_request_error"
require_relative "easy_ssf/stream_delivery"
require_relative "easy_ssf/stream_request"
require_relative "easy_ssf/stream_configuration"
require_relative "easy_ssf/stream_status"
require_relative "easy_ssf/format"
require_relative "easy_ssf/member"
require_relative "easy_ssf/subject_identifier"
require_relative "easy_ssf/subject"
require_relative "easy_ssf/subjects"
require_relative "easy_ssf/set_builder"
require_relative "easy_ssf/event_token"
require_relative "easy_ssf/subject_compatibility_mode"
require_relative "easy_ssf/initiating_entity"
require_relative "easy_ssf/event"
require_relative "easy_ssf/generic_event_builder"
require_relative "easy_ssf/generic_event"
require_relative "easy_ssf/stream_event"
require_relative "easy_ssf/caep/kind"
require_relative "easy_ssf/caep/event"
require_relative "easy_ssf/caep/payload_builder"
require_relative "easy_ssf/caep"
require_relative "easy_ssf/risc/kind"
require_relative "easy_ssf/risc/event"
require_relative "easy_ssf/risc"
require_relative "easy_ssf/scim/operation"
require_relative "easy_ssf/scim/scim_subject"
require_relative "easy_ssf/scim/event"
require_relative "easy_ssf/scim"

# where the exceptions of the library are made, see EasySsf::Uris.reason_of
EasySsf::Uris.library_root(File.join(__dir__, "easy_ssf"))
