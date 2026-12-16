# frozen_string_literal: true

module ScimProvisioning
  # Mirrors the SCIM Events about Users into the UserDirectory. The receiver calls it for every
  # verified SET: EasySsf.scim_handler dispatches the SCIM Events of the SET to the method of
  # their operation.
  #
  # +full+ events carry the resource (or the patch) as +data+ and are applied directly. +notice+
  # events only name the attributes that changed: the application would fetch the resource from
  # the SCIM service provider with a GET of the subject's uri, which this example does not have,
  # so it logs them. Like every handler it is idempotent: applying an event twice leaves the
  # directory in the same state.
  class ScimProvisioningHandler < EasySsf::ScimHandler
    # +directory+ is the UserDirectory to mirror into, +logger+ where the handler says what it
    # did (EasySsf.logger if +nil+).
    def initialize(directory, logger: nil)
      super()
      @directory = directory
      @logger = logger || EasySsf.logger
    end

    # Every SCIM Event of a SET comes through here (EasySsf::ScimEventHandler): only Users with
    # a subject are mirrored, and those go on to the method of their operation.
    def on_scim_event(event, context)
      subject = event.subject
      if subject.nil? || subject.id.nil?
        @logger.warn { "#{alias_of(event)} has no SCIM subject, ignored jti=#{context.event_token.jti}" }
      elsif subject.resource_type != "Users"
        @logger.info { "#{alias_of(event)}: only Users are mirrored uri=#{subject.uri}" }
      else
        EasySsf.dispatch_scim_event(self, event, context)
      end
    end

    # <tt>feed:add</tt>: nothing to mirror, the representation comes with the create event.
    def on_feed_add(event, _context)
      @logger.info { "#{alias_of(event)}: #{event.subject.uri} joined the feed" }
    end

    # <tt>feed:remove</tt>: the resource is no longer reported, which does not delete it.
    def on_feed_remove(event, _context)
      @logger.info { "#{alias_of(event)}: #{event.subject.uri} left the feed, the user stays in the directory" }
    end

    # <tt>prov:create:full</tt> stores the user.
    def on_create(event, _context)
      store(event, "created")
    end

    # <tt>prov:put:full</tt> replaces the user.
    def on_put(event, _context)
      store(event, "replaced")
    end

    # <tt>prov:patch:full</tt> applies the PatchOp to the user.
    def on_patch(event, _context)
      return notice(event, "modified") unless event.full? && !event.data.nil?

      patched = @directory.update(event.subject.id) do |user|
        apply_patch(user, event.data).with_version(event.version)
      end
      if patched.nil?
        @logger.warn { "#{alias_of(event)}: #{event.subject.uri} is not in the directory, nothing to patch" }
      else
        @logger.info { "#{alias_of(event)}: patched #{patched}" }
      end
    end

    # <tt>prov:delete</tt> removes the user.
    def on_delete(event, _context)
      removed = @directory.remove(event.subject.id)
      @logger.info { "#{alias_of(event)}: deleted #{removed || event.subject.uri}" }
    end

    # <tt>prov:activate</tt>: the user may log in again.
    def on_activate(event, _context)
      set_active(event, true)
    end

    # <tt>prov:deactivate</tt>: the user may no longer log in.
    def on_deactivate(event, _context)
      set_active(event, false)
    end

    private

    def store(event, what)
      return notice(event, what) unless event.full? && !event.data.nil?

      subject = event.subject
      user = User.from_scim(subject.id, subject.external_id, event.data, event.version)
      @directory.save(user)
      @logger.info { "#{alias_of(event)}: #{what} #{user}" }
    end

    def set_active(event, active)
      user = @directory.update(event.subject.id) { |found| found.with(active: active).with_version(event.version) }
      if user.nil?
        @logger.warn { "#{alias_of(event)}: #{event.subject.uri} is not in the directory" }
      else
        @logger.info { "#{alias_of(event)}: #{active ? "activated" : "deactivated"} #{user}" }
      end
    end

    def notice(event, what)
      @logger.info do
        "#{alias_of(event)}: #{event.subject.uri} #{what}, changed #{event.attributes.inspect}; a notice event " \
          "has no data, the application would GET the resource from the SCIM service provider"
      end
    end

    # Applies the Operations of a SCIM PatchOp (RFC 7644, section 3.5.2) to the user, as far as
    # this application mirrors the attributes: replace and add of a top-level attribute by path,
    # or of several attributes with a value object and no path; remove of emails.
    def apply_patch(user, patch_op)
      Array(patch_op["Operations"]).grep(Hash).reduce(user) do |patched, operation|
        path = EasySsf::Claims.string_member(operation, "path")
        value = operation["value"]
        case operation["op"].to_s.downcase
        when "add", "replace"
          next patched.patched(path, value) unless path.nil?
          next patched unless value.is_a?(Hash)

          value.reduce(patched) { |changed, (attribute, member)| changed.patched(attribute, member) }
        when "remove"
          path == "emails" ? patched.patched("emails", nil) : patched
        else
          @logger.debug { "unknown PatchOp operation op=#{operation["op"].inspect}" }
          patched
        end
      end
    end

    def alias_of(event)
      EasySsf::EventTypes.alias_of(event.event_type)
    end
  end
end
