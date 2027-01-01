# frozen_string_literal: true

module EasySsf
  module Internal
    # One setting of a ConfigSection: its name, what it holds and its default.
    #
    # +type+ is <tt>:boolean</tt>, <tt>:integer</tt>, <tt>:string</tt>, <tt>:duration</tt> (Numeric
    # seconds), <tt>:data_size</tt> (Integer bytes), <tt>:strings</tt> (an Array of Strings),
    # <tt>:string_map</tt> (a Hash of Strings), <tt>:duration_map</tt> (a Hash of Numeric seconds
    # by name), <tt>:families</tt> (event families by name, each its namespace or an
    # EventFamilySettings), a ConfigSection class (a nested section) or
    # <tt>{ String => SectionClass }</tt> (sections by name).
    Setting = Data.define(:name, :type, :default, :secret) do
      # The key of the setting in a configuration file, kebab-case.
      def key
        name.to_s.tr("_", "-")
      end

      # The value of the setting in a new section; collections and sections are never shared.
      def initial
        case type
        when :strings then []
        when :string_map, :duration_map, :families, Hash then {}
        when Class then type.new
        else default
        end
      end
    end
  end
end
