# frozen_string_literal: true

module EasySsf
  # Creates the tables only in an embedded database (SQLite), which has no migration tool of its
  # own. The default.
  SCHEMA_EMBEDDED = "embedded"

  # Creates a missing table and adds the columns of this release to a table of an older one.
  SCHEMA_ALWAYS = "always"

  # Never touches the tables: the application creates them with the SQL that ships with the
  # stores. A missing or outdated table fails the start with the statements to run.
  SCHEMA_NEVER = "never"

  # The database stores, which keep processed SETs, revocations and the acknowledgements a poller
  # owes in the database of the application, shared by all its instances.
  class DataConfig < Internal::ConfigSection
    # Whether the database stores are used. +false+ keeps the state of the receiver in memory
    # although the stores were added, for example in a test environment.
    setting :enabled, :boolean, true
    # When to create the tables if they do not exist: +embedded+ (the default), +always+ or +never+.
    setting :initialize_schema, :string, SCHEMA_EMBEDDED
    # The prefix of the names of the tables, +EASYSSF_+ by default. Letters, digits, +_+ and
    # <tt>.</tt> (for a schema) only.
    setting :table_prefix, :string, "EASYSSF_"
    # How often expired rows are purged. The stores also purge when they are written to; zero
    # turns the periodic cleanup off. 15 minutes by default.
    setting :cleanup_interval, :duration, 900
    # How long the store keeps an acknowledgement a polling receiver owes its transmitter if no
    # poll request manages to deliver it. 7 days by default.
    setting :ack_retention, :duration, 7 * 86_400
    # How many acknowledgements one +DELETE+ of the store removes at once; databases limit the
    # parameters of a statement. 100 by default.
    setting :ack_delete_batch_size, :integer, 100

    # The configured mode, one of SCHEMA_EMBEDDED, SCHEMA_ALWAYS and SCHEMA_NEVER; +nil+ for an
    # unknown name.
    def schema_initialization
      mode = initialize_schema.to_s.strip.downcase
      return SCHEMA_EMBEDDED if mode.empty?

      [SCHEMA_EMBEDDED, SCHEMA_ALWAYS, SCHEMA_NEVER].find { |known| known == mode }
    end
  end
end
