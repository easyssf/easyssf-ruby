# frozen_string_literal: true

require "bundler/setup"
require "rake/testtask"

GEMS = %w[easyssf-core easyssf-receiver easyssf-test].freeze

# rake test runs every gem's tests in one process; rake test:easyssf-core those of one gem.
Rake::TestTask.new(:test) do |t|
  t.libs = GEMS.map { |gem| "#{gem}/test" }
  t.test_files = FileList["{#{GEMS.join(",")}}/test/**/test_*.rb"].exclude("**/test_helper.rb")
  t.warning = true
end

namespace :test do
  GEMS.each do |gem|
    Rake::TestTask.new(gem) do |t|
      t.libs = ["#{gem}/test"]
      t.test_files = FileList["#{gem}/test/**/test_*.rb"].exclude("**/test_helper.rb")
      t.warning = true
    end
  end
end

desc "Build every gem into pkg/"
task :build do
  mkdir_p "pkg"
  GEMS.each do |gem|
    Dir.chdir(gem) { sh "gem build #{gem}.gemspec --output ../pkg/#{gem}-#{File.read("../VERSION").strip}.gem" }
  end
end

desc "Run RuboCop"
task :lint do
  sh "bundle exec rubocop"
end

task default: %i[test lint]
