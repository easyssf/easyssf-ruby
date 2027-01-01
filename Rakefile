# frozen_string_literal: true

require "bundler/setup"
require "rake/testtask"

# the gems that are published
PUBLISHED = %w[easyssf-core easyssf-receiver easyssf-test].freeze
# and the ones that are built and tested with the project only: the transmitter is a proof of
# concept
GEMS = (PUBLISHED + %w[easyssf-transmitter]).freeze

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

desc "Build the gems that are published into pkg/"
task :build do
  mkdir_p "pkg"
  PUBLISHED.each do |gem|
    Dir.chdir(gem) { sh "gem build #{gem}.gemspec --output ../pkg/#{gem}-#{File.read("../VERSION").strip}.gem" }
  end
end

desc "Run RuboCop"
task :lint do
  sh "bundle exec rubocop"
end

task default: %i[test lint]
