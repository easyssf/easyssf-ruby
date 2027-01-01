# frozen_string_literal: true

module EasySsf
  # A version of the Shared Signals Framework specification, as a transmitter names the one it
  # implements in the +spec_version+ of its metadata (SSF 1.0, section 7.1): the numerical
  # portion of the name of the specification, +1_0+ for the final one and <tt>1_0-ID1</tt> for an
  # implementer's draft. The port of +SsfVersion+ of the Java library.
  #
  # These are the versions easyssf knows, in the order they were published. A transmitter may
  # name another one, so what is read from metadata stays a String
  # (TransmitterMetadata#spec_version), and SpecVersion.named tells whether it is one of these.
  # The version says what a transmitter claims; how a receiver and a transmitter talk to each
  # other is the Profile.
  class SpecVersion < Enum
    # The first implementer's draft, published as the Shared Signals and Events Framework (SSE).
    # A transmitter that names no version is taken to implement this one (SSF 1.0, section 7.1).
    SSF_1_0_ID1 = value("1_0-ID1")
    # The second implementer's draft.
    SSF_1_0_ID2 = value("1_0-ID2")
    # The third implementer's draft.
    SSF_1_0_ID3 = value("1_0-ID3")
    # The final OpenID Shared Signals Framework 1.0.
    SSF_1_0 = value("1_0")

    # Whether this is an implementer's draft and no final specification.
    def draft?
      value.include?("-ID")
    end

    # The version of that name; SSF_1_0_ID1 for +nil+ or <tt>""</tt>, a transmitter that names
    # none, which is what it is taken to implement then (SSF 1.0, section 7.1); +nil+ for a
    # version easyssf does not know. Python's +SpecVersion.of+: +of+ is taken by Enum here and
    # raises for what is no value.
    def self.named(spec_version)
      Claims.blank?(spec_version) ? SSF_1_0_ID1 : from_value(spec_version)
    end
  end
end
