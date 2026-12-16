# frozen_string_literal: true

# The vocabulary of the OpenID Shared Signals Framework: SETs, subjects, delivery methods, stream
# configuration, transmitter metadata, event types with aliases, and the typed CAEP, RISC and SCIM
# events. The port of +easyssf-core+ of the Java library.
#
# Everything lives in the EasySsf module. EasySsf::Signing (signing SETs, needs the jwt gem) is
# not loaded here: <tt>require "easyssf/core/signing"</tt>.
module EasySsf
end

require_relative "core/version"
require_relative "core/enum"
require_relative "core/claims"
require_relative "core/event_types"
require_relative "core/delivery"
require_relative "core/metadata"
require_relative "core/stream"
require_relative "core/subject"
require_relative "core/subjects"
require_relative "core/token"
require_relative "core/caep"
require_relative "core/risc"
require_relative "core/scim"
