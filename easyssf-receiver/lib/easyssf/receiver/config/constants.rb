# frozen_string_literal: true

module EasySsf
  # The key the settings are bound from.
  CONFIGURATION_SECTION = "easyssf.receiver"
  # The name of the transmitter configured at <tt>easyssf.receiver</tt>.
  DEFAULT_TRANSMITTER_NAME = "default"

  # The receiver does not touch the stream; the transmitter is configured out of band.
  STREAM_MANAGEMENT_NONE = "none"
  # The receiver reuses, updates or creates the stream it wants.
  STREAM_MANAGEMENT_RECEIVER = "receiver"

  # Creates the tables only in an embedded database (SQLite), which has no migration tool of its
  # own. The default.
  SCHEMA_EMBEDDED = "embedded"
  # Creates a missing table and adds the columns of this release to a table of an older one.
  SCHEMA_ALWAYS = "always"
  # Never touches the tables: the application creates them with the SQL that ships with the
  # stores. A missing or outdated table fails the start with the statements to run.
  SCHEMA_NEVER = "never"

  # The attributes of a +scim+ subject and the claims of the logged-in user they are matched by
  # when none are configured (<tt>session-termination.scim-attribute-claims</tt>), as pairs.
  DEFAULT_SCIM_ATTRIBUTE_CLAIMS = [
    %w[externalId sub].freeze,
    %w[id sub].freeze,
    %w[userName preferred_username].freeze
  ].freeze
end
