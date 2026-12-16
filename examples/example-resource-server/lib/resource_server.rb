# frozen_string_literal: true

# A resource server: every request to the API needs an access token of the identity provider.
# The SSF receiver adds the push endpoint and rejects the access tokens of sessions the identity
# provider revoked. The identity provider is both the issuer of the access tokens and the SSF
# transmitter; the defaults fit the Keycloak of <tt>examples/keycloak</tt>. The port of the Spring
# Boot +example-resource-server+ after the Python example.
#
#   bundle exec bin/resource-server          # PUSH stream of the client example-resource-server
#   bundle exec bin/resource-server --poll   # POLL stream of the client example-poll-receiver
#
# The application contains no SSF code apart from the receiver configuration in
# +resource_server/config+ and the handler that logs the events; +resource_server/auth+ validates
# the access tokens, which Spring Security does for the Java example.
module ResourceServer
end

require_relative "resource_server/config"
require_relative "resource_server/auth"
require_relative "resource_server/app"
