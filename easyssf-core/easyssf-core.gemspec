# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "easyssf-core"
  spec.version = File.read(File.expand_path("../VERSION", __dir__)).strip
  spec.summary = "The vocabulary of the OpenID Shared Signals Framework"
  spec.description = "SETs, subjects, event types, the typed CAEP, RISC and SCIM events, stream " \
                     "configuration and transmitter metadata of the OpenID Shared Signals Framework (SSF 1.0)."
  spec.authors = ["the easyssf authors"]
  spec.license = "Apache-2.0"
  spec.homepage = "https://easyssf.org"
  spec.metadata = {
    "source_code_uri" => "https://github.com/easyssf/easyssf-ruby",
    "changelog_uri" => "https://github.com/easyssf/easyssf-ruby/blob/main/CHANGELOG.md",
    "rubygems_mfa_required" => "true"
  }
  spec.required_ruby_version = ">= 3.3"
  spec.files = Dir["lib/**/*.rb", "README.md"]
  spec.require_paths = ["lib"]

  # no runtime dependencies: easyssf/core/signing needs the jwt gem and says so when it is missing
end
