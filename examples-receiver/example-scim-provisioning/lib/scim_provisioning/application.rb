# frozen_string_literal: true

module ScimProvisioning
  # The assembled application: +rack+ is the Rack application (the health and the Api),
  # +receiver+ the EasySsf::Receiver, +directory+ the UserDirectory the events are mirrored into
  # and +demo+ the DemoScimProvider, +nil+ without the demo.
  Application = Data.define(:rack, :receiver, :directory, :demo)
end
