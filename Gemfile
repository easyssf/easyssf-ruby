# frozen_string_literal: true

source "https://rubygems.org"

# The gems of this repository, from their directories: one workspace, one Gemfile.lock.
gem "easyssf-core", path: "easyssf-core"
gem "easyssf-receiver", path: "easyssf-receiver"
gem "easyssf-test", path: "easyssf-test"
# a proof of concept that is built and tested with the project and not published
gem "easyssf-transmitter", path: "easyssf-transmitter"

group :development do
  gem "minitest", ">= 5.25"
  gem "rack-test", "~> 2.2"
  gem "rake", "~> 13.2"
  gem "rubocop", "~> 1.93", require: false
  gem "rubocop-minitest", require: false
  gem "rubocop-rake", require: false
end
