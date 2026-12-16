# frozen_string_literal: true

require "json"
require "securerandom"

module ScimProvisioning
  # Plays the SCIM service provider: every operation on a user becomes a SCIM Event (RFC 9967)
  # that the demo transmitter (the EasySsf::Testing::TestTransmitter of +easyssf-test+) delivers
  # to the receiver of this very application: the provider signs the SET with the key of the
  # transmitter and queues it there, and the receiver gets it with its next poll. The operations
  # are driven by the API under <tt>/demo/scim</tt> (Api) and, with autoplay, by #play, which
  # tells the life of two users once the receiver has registered its stream, one SET every few
  # seconds.
  #
  # The SETs transmitted are kept, decoded, for <tt>GET /demo/scim/events</tt>: that is what a
  # SCIM Event looks like on the wire.
  class DemoScimProvider
    # The receiver has not registered its stream yet, so there is no audience to address a SET
    # to.
    class NotReadyError < StandardError
      def initialize(message = "The receiver has not registered its stream yet, try again in a moment")
        super
      end
    end

    # Alice in the scripted demo.
    ALICE = "/Users/2b2f880af6674ac284bae9381673d462"
    # Bob in the scripted demo.
    BOB = "/Users/c3a6e1f0b2d94f0e9a7c5d8b6e4f2a10"
    # The time between two steps of the scripted demo, in seconds.
    PAUSE = 4
    # How often #play looks for the stream of the receiver while it waits for it, in seconds.
    STREAM_CHECK_INTERVAL = 0.2

    USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
    PATCH_OP_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
    private_constant :USER_SCHEMA, :PATCH_OP_SCHEMA, :STREAM_CHECK_INTERVAL

    # The URI of a new user.
    def self.new_user_uri
      "/Users/#{SecureRandom.hex(16)}"
    end

    # +transmitter+ is the EasySsf::Testing::TestTransmitter the provider transmits through,
    # +logger+ where it tells what it does (EasySsf.logger if +nil+).
    def initialize(transmitter, logger: nil)
      @transmitter = transmitter
      @logger = logger || EasySsf.logger
      @lock = Mutex.new
      @stopping = ConditionVariable.new
      @stopped = false
      @player = nil
      @versions = Hash.new(0)
      @external_ids = {}
      @transmitted = []
    end

    # Whether the receiver has registered its stream at the transmitter, so that SETs can be
    # transmitted.
    def ready?
      !@transmitter.streams.empty?
    end

    # -- the operations --------------------------------------------------------------------------

    # Creates the user: <tt>feed:add</tt> and <tt>prov:create:full</tt> in one SET, as RFC 9967
    # allows for events about the same resource. Returns the SET transmitted, see #transmitted;
    # so do the other operations.
    #
    # Raises NotReadyError while the receiver has not registered its stream; so do the other
    # operations.
    def create(uri, external_id, user)
      @lock.synchronize { @external_ids[uri] = external_id } unless external_id.nil?
      transmit(uri, EasySsf::EventTypes::SCIM_FEED_ADD => {},
                    EasySsf::EventTypes::SCIM_PROV_CREATE_FULL => { "version" => next_version(uri), "data" => user })
    end

    # Replaces the user with SCIM PUT: <tt>prov:put:full</tt> with the new representation.
    def replace(uri, user)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_PUT_FULL => { "version" => next_version(uri), "data" => user })
    end

    # Modifies the user with SCIM PATCH: <tt>prov:patch:full</tt> with the PatchOp.
    def patch(uri, patch_op)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_PATCH_FULL => { "version" => next_version(uri), "data" => patch_op })
    end

    # Reports a modification without its data: <tt>prov:patch:notice</tt> naming the attributes
    # that changed.
    def patch_notice(uri, attributes)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_PATCH_NOTICE =>
                      { "version" => next_version(uri), "attributes" => attributes })
    end

    # Activates the user: <tt>prov:activate</tt>.
    def activate(uri)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_ACTIVATE => {})
    end

    # Deactivates the user: <tt>prov:deactivate</tt>.
    def deactivate(uri)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_DEACTIVATE => {})
    end

    # Deletes the user: <tt>prov:delete</tt>, which has no payload attributes and removes the
    # resource from the feed as well.
    def delete(uri)
      transmit(uri, EasySsf::EventTypes::SCIM_PROV_DELETE => {})
    ensure
      @lock.synchronize do
        @versions.delete(uri)
        @external_ids.delete(uri)
      end
    end

    # The SETs transmitted so far, oldest first: the compact JWT as +set+ and its decoded
    # +claims+.
    def transmitted
      @lock.synchronize { @transmitted.dup }
    end

    # A headline in the log for the step that follows, to scroll along in a demo.
    def narrate(what_happens)
      # the line break leaves an empty line in the log before the headline
      @logger.info { "\n### #{what_happens}" }
    end

    # -- the scripted demo -----------------------------------------------------------------------

    # Plays #play on a thread of its own and returns at once; #stop ends it.
    def start_playing(pause: PAUSE)
      @lock.synchronize do
        @player ||= Thread.new { play(pause: pause) }.tap do |thread|
          thread.name = "demo-scim-provider"
          thread.report_on_exception = false
        end
      end
      self
    end

    # Ends the scripted demo, if it is still playing, and waits for its thread.
    def stop
      player = @lock.synchronize do
        @stopped = true
        @stopping.broadcast
        @player
      end
      player&.join
      nil
    end

    # The life of two users: created, modified, replaced, deactivated, deleted, with +pause+
    # seconds between the steps. It starts once the receiver has registered its stream.
    def play(pause: PAUSE)
      return unless wait_for_the_stream

      @logger.info { "The receiver registered its stream, the demo SCIM service provider starts" }
      finished = script.each_with_index.all? do |(what_happens, step), index|
        next false if index.positive? && wait(pause) # stopped

        narrate(what_happens)
        step.call
        true
      end
      return unless finished

      @logger.info do
        "The demo SCIM service provider is done, GET /users shows the result once the receiver has polled, " \
          "GET #{Config::DEMO_PATH}/events the SETs"
      end
    rescue NotReadyError => e
      # the stream was deleted meanwhile: the receiver was stopped
      @logger.error { "The demo SCIM service provider gives up: #{e.message}" }
    end

    private

    # The steps of the scripted demo, each with its headline for the log.
    def script
      [
        ["Alice is created at the service provider and joins the feed: feed:add and prov:create:full in one SET, " \
         "with her representation as data",
         -> { create(ALICE, "alice", user("alice", "Alice Adams", "alice@example.com")) }],
        ["Bob is created as well", -> { create(BOB, "bob", user("bob", "Bob Brown", "bob@example.com")) }],
        ["Alice marries: a SCIM PATCH changes her display name and adds an email, prov:patch:full carries the " \
         "PatchOp as data",
         lambda do
           patch(ALICE, "schemas" => [PATCH_OP_SCHEMA], "Operations" => [
                   { "op" => "replace", "path" => "displayName", "value" => "Alice Baker" },
                   { "op" => "add", "path" => "emails",
                     "value" => [{ "type" => "work", "value" => "alice@example.com" },
                                 { "type" => "home", "value" => "alice.baker@home.example" }] }
                 ])
         end],
        ["Bob is replaced wholesale with a SCIM PUT: prov:put:full carries the new representation",
         -> { replace(BOB, user("robert", "Robert Brown", "robert@example.com")) }],
        ["Alice's phone number changes, reported as a notice: prov:patch:notice names the attribute but carries " \
         "no data, the receiver would have to GET the resource",
         -> { patch_notice(ALICE, ["phoneNumbers"]) }],
        ["Alice leaves the company and is deactivated: prov:deactivate, an event without payload",
         -> { deactivate(ALICE) }],
        ["Bob is deleted: prov:delete, which also removes him from the feed", -> { delete(BOB) }]
      ]
    end

    # A SCIM User resource (RFC 7643, section 4.1); an application would build it from its own
    # objects.
    def user(user_name, display_name, email)
      {
        "schemas" => [USER_SCHEMA], "userName" => user_name, "displayName" => display_name,
        "emails" => [{ "type" => "work", "value" => email, "primary" => true }], "active" => true
      }
    end

    # Builds and signs the SET with the events about the resource and queues it at the
    # transmitter, where the receiver polls it.
    def transmit(uri, events)
      stream = @transmitter.streams.first
      raise NotReadyError if stream.nil?

      external_id = @lock.synchronize { @external_ids[uri] }
      subject = EasySsf::Subjects.scim(uri, external_id: external_id)
      claims = @transmitter.set_claims_with_payload(events.keys.first, subject, nil)
      # the receiver expects the audience the transmitter assigned to the stream
      claims["aud"] = stream["aud"]
      claims["txn"] = SecureRandom.hex(16)
      claims["events"] = events
      set = @transmitter.sign_set(claims)
      @transmitter.queue_set(set)
      transmitted = { "set" => set, "claims" => claims }
      @lock.synchronize { @transmitted << transmitted }
      # the decoded SET in the log: this is what a SCIM Event looks like
      @logger.info do
        aliases = events.keys.map { |event_type| EasySsf::EventTypes.alias_of(event_type) }
        "Transmitted SET #{claims["jti"]} with [#{aliases.join(", ")}] for #{uri}:\n#{JSON.pretty_generate(claims)}"
      end
      transmitted
    end

    def next_version(uri)
      @lock.synchronize { @versions[uri] += 1 }.to_s
    end

    # Waits until the receiver has registered its stream; false if the provider was stopped
    # meanwhile.
    def wait_for_the_stream
      loop do
        return true if ready?
        return false if wait(STREAM_CHECK_INTERVAL)
      end
    end

    # Waits for the seconds; true if the provider was stopped meanwhile.
    def wait(seconds)
      @lock.synchronize do
        @stopping.wait(@lock, seconds) unless @stopped || !seconds.positive?
        @stopped
      end
    end
  end
end
