# frozen_string_literal: true

version = File.read(File.expand_path("../VERSION", __dir__)).strip

Gem::Specification.new do |spec|
  spec.name = "easyssf-receiver"
  spec.version = version
  spec.summary = "A receiver for the OpenID Shared Signals Framework"
  spec.description = "An SSF 1.0 receiver: SET verification, de-duplication, push and poll delivery, stream " \
                     "management, typed CAEP, RISC and SCIM handlers, token revocation and session termination."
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

  spec.add_dependency "easyssf-core", version
  spec.add_dependency "faraday", "~> 2.12"
  spec.add_dependency "jwt", "~> 3.1"
  spec.add_dependency "logger"
end
