# frozen_string_literal: true

version = File.read(File.expand_path("../VERSION", __dir__)).strip

# A proof of concept: built and tested with the project and not pushed to rubygems.org. The
# allowed_push_host keeps a `gem push` from publishing it by accident.
Gem::Specification.new do |spec|
  spec.name = "easyssf-transmitter"
  spec.version = version
  spec.summary = "A minimal SSF transmitter, in memory: an experimental proof of concept that is not published"
  spec.description = "Transmitter metadata, stream management, verification, and poll and push delivery of " \
                     "signed SETs through an outbox, everything in memory. It exists to use the types of " \
                     "easyssf-core from the producing side and to test the receiver against. Experimental: its " \
                     "API may change in any release."
  spec.authors = ["the easyssf authors"]
  spec.license = "Apache-2.0"
  spec.homepage = "https://easyssf.org"
  spec.metadata = {
    "source_code_uri" => "https://github.com/easyssf/easyssf-ruby",
    "changelog_uri" => "https://github.com/easyssf/easyssf-ruby/blob/main/CHANGELOG.md",
    "allowed_push_host" => "https://not-published.invalid",
    "rubygems_mfa_required" => "true"
  }
  spec.required_ruby_version = ">= 3.3"
  spec.files = Dir["lib/**/*.rb", "README.md"]
  spec.require_paths = ["lib"]

  spec.add_dependency "easyssf-core", version
  spec.add_dependency "faraday", "~> 2.12"
  spec.add_dependency "jwt", "~> 3.4"
end
