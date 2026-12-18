# frozen_string_literal: true

module EasySsf
  module Testing
    # An error a polling receiver reported for a SET (the +setErrs+ member of a poll request,
    # RFC 8936, section 2.2): the +jti+ of the SET, the error +code+ and the +description+, each
    # +nil+ if the report lacks it.
    ReportedError = Data.define(:jti, :code, :description)
  end
end
