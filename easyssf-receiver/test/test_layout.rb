# frozen_string_literal: true

require "test_helper"
require "easy_ssf/receiver"
require "easy_ssf/rack"

# Ruby only: the files follow the Zeitwerk naming convention, so that EasySsf::EventToken is found
# in <tt>easy_ssf/event_token.rb</tt> and EasySsf::Caep::Event in <tt>easy_ssf/caep/event.rb</tt>.
# The files are loaded with +require_relative+, not by Zeitwerk; this test is what keeps the
# layout.
class ReceiverLayoutTest < Minitest::Test
  LIB = File.expand_path("../lib", __dir__)

  # The constant path Zeitwerk derives from a file below +lib+: <tt>easy_ssf/caep/event.rb</tt>
  # is <tt>EasySsf::Caep::Event</tt>, <tt>version.rb</tt> is +VERSION+ as for any gem.
  def self.constant_path(file)
    file.delete_prefix("#{LIB}/").delete_suffix(".rb").split("/").map do |segment|
      segment == "version" ? "VERSION" : segment.split("_").map(&:capitalize).join
    end
  end

  def self.underscore(name)
    name.to_s.gsub(/([A-Z]+)([A-Z][a-z])/, '\1_\2').gsub(/([a-z\d])([A-Z])/, '\1_\2').downcase
  end

  FILES = Dir[File.join(LIB, "**", "*.rb")]

  def test_every_file_defines_the_constant_its_path_names
    refute_empty FILES
    FILES.each do |file|
      path = self.class.constant_path(file)
      constant = path.reduce(Object) do |namespace, name|
        assert namespace.const_defined?(name, false), "#{file} should define #{path.join("::")}"
        namespace.const_get(name, false)
      end
      next unless constant.is_a?(Module)

      assert_equal path.join("::"), constant.name, "#{file} should define #{path.join("::")}"
    end
  end

  def test_every_class_and_module_of_this_gem_has_its_file
    pending = [EasySsf]
    until pending.empty?
      namespace = pending.shift
      namespace.constants(false).each do |name|
        constant = namespace.const_get(name, false)
        file, = namespace.const_source_location(name.to_s, false)
        next unless constant.is_a?(Module) && file&.start_with?("#{LIB}/")
        next if constant.name == "EasySsf::Internal" # reopened by the files whose helpers it holds

        directory = File.join(LIB, *"#{namespace.name}::#{name}".split("::").map { |part| self.class.underscore(part) })
        # a namespace whose classes have files of their own, or a class or module in its file
        if File.directory?(directory)
          pending << constant
        elsif !namespace.is_a?(Class)
          assert_equal "#{directory}.rb", file, "#{constant} should be defined in #{directory}.rb"
        end
      end
    end
  end
end
