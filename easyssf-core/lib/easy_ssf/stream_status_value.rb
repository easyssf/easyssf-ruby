# frozen_string_literal: true

module EasySsf
  # Stream statuses (SSF 1.0, section 8.1.2); an open set.
  module StreamStatusValue
    # The stream delivers events.
    ENABLED = "enabled"
    # The stream holds events back and delivers them when enabled again.
    PAUSED = "paused"
    # The stream delivers no events and drops them.
    DISABLED = "disabled"
  end
end
