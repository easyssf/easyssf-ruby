# frozen_string_literal: true

module EasySsf
  # A URL is not acceptable to the UriPolicy: not absolute, with a fragment where none is allowed,
  # not https where https is required, or a redirect that leaves the origin. The message says
  # which.
  class UriPolicyError < Error; end
end
