# frozen_string_literal: true

module ScimProvisioning
  # A user of the local directory, the mirror of a SCIM User resource (RFC 7643, section 4.1):
  # the attributes this application cares about, and the ETag version the service provider
  # reported with the last event about the resource. +id+ is the id of the resource, the last
  # segment of the subject's uri, +external_id+ the +externalId+ of the subject, +emails+ the
  # addresses of the +emails+ attribute.
  User = Data.define(:id, :external_id, :user_name, :display_name, :emails, :active, :version) do
    # Builds the user from the +data+ of a <tt>prov:create:full</tt> or <tt>prov:put:full</tt>
    # event, the representation of the resource.
    def self.from_scim(id, external_id, data, version)
      new(id: id, external_id: external_id, user_name: EasySsf::Claims.string_member(data, "userName"),
          display_name: display_name_of(data), emails: emails_of(data["emails"]),
          active: data["active"] != false, version: version)
    end

    # The +displayName+ of the representation, or the name assembled from its +name+.
    def self.display_name_of(data)
      name = EasySsf::Claims.object_member(data, "name") || {}
      assembled = name.values_at("givenName", "familyName").grep(String).join(" ").strip
      EasySsf::Claims.string_member(data, "displayName") || EasySsf::Claims.string_member(name, "formatted") ||
        (assembled unless assembled.empty?)
    end

    # The values of the multi-valued +emails+ attribute: complex values with a +value+ member, or
    # plain strings.
    def self.emails_of(value)
      return [] unless value.is_a?(Array)

      value.filter_map { |email| email.is_a?(Hash) ? EasySsf::Claims.string_member(email, "value") : email }
           .grep(String)
    end

    # The user with one attribute of a SCIM PATCH (replace or add) applied. Attributes this
    # application does not mirror are ignored.
    def patched(attribute, value)
      case attribute
      when "userName" then with(user_name: value.is_a?(String) ? value : nil)
      when "displayName" then with(display_name: value.is_a?(String) ? value : nil)
      when "emails" then with(emails: self.class.emails_of(value))
      when "active" then with(active: value != false && value != "false")
      else self
      end
    end

    # The user with the version, if the event carried one.
    def with_version(version)
      version.nil? ? self : with(version: version)
    end

    # The user as <tt>/users</tt> shows it, with the attribute names of SCIM.
    def as_json
      {
        "id" => id, "externalId" => external_id, "userName" => user_name, "displayName" => display_name,
        "emails" => emails, "active" => active, "version" => version
      }.compact
    end

    def to_s
      "User[id=#{id}, externalId=#{external_id}, userName=#{user_name}, displayName=#{display_name}, " \
        "emails=[#{emails.join(", ")}], active=#{active}, version=#{version}]"
    end
  end
end
