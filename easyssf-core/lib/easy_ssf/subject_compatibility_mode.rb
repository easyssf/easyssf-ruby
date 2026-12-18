# frozen_string_literal: true

module EasySsf
  # Which convention for the subject of a SET a peer follows.
  #
  # SSF 1.0 requires a top-level +sub_id+ claim in every SET, including those of the CAEP and RISC
  # event types defined before it; earlier drafts put the subject into the event payload instead.
  # A receiver validates by it, a transmitter would emit by it. +to_s+ is the name used in
  # configuration: +strict+ or +legacy+.
  class SubjectCompatibilityMode < Enum
    # SSF 1.0: a SET without a top-level +sub_id+ is rejected as +invalid_request+. The default.
    STRICT = value("strict")
    # Makes the top-level +sub_id+ optional, for transmitters that follow earlier drafts; the
    # event context then reads the +subject+ member of the event payload.
    LEGACY = value("legacy")
  end
end
