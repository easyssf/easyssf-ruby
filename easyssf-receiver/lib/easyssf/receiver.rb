# frozen_string_literal: true

require "easyssf/core"

# An SSF receiver, framework independent and thread based: SET verification, de-duplication, push
# and poll delivery, stream management, typed CAEP, RISC and SCIM handlers, token revocation,
# session termination and metrics. The port of +easyssf-receiver+ of the Java library.
#
# The files follow the Python modules: +errors+ (the error classes, the clock and the logger),
# +event+ (EventContext and the handlers), +dedup+, +metrics+, +config+ (ReceiverConfig), +jwks+,
# +verifier+, +processor+, +push+, +authorizer+, +transmitter+, +stream+, +poll+, +receiver+
# (Receiver, which assembles everything from a ReceiverConfig), the typed handlers +caep+, +risc+
# and +scim+, +revocation+ and +session+. <tt>require "easyssf/receiver/rack"</tt> mounts the push
# endpoint on any Rack framework.
module EasySsf
end

require_relative "receiver/errors"
require_relative "receiver/event"
require_relative "receiver/dedup"
require_relative "receiver/metrics"
require_relative "receiver/config"
require_relative "receiver/authorizer"
require_relative "receiver/transmitter"
require_relative "receiver/jwks"
require_relative "receiver/verifier"
require_relative "receiver/processor"
require_relative "receiver/push"
require_relative "receiver/stream"
require_relative "receiver/poll"
require_relative "receiver/revocation"
require_relative "receiver/session"
require_relative "receiver/caep"
require_relative "receiver/risc"
require_relative "receiver/scim"
require_relative "receiver/receiver"
