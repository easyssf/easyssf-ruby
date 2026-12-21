# easyssf-receiver

An SSF receiver for Ruby, independent of any web framework: SET verification (RFC 8417), push
(RFC 8935) and poll (RFC 8936) delivery, stream management (SSF 1.0, section 8), de-duplication,
typed CAEP, RISC and SCIM handlers, token revocation and session termination within the issuers a
transmitter is responsible for, and client authentication at the token endpoint with a secret,
`private_key_jwt`, a client assertion or a TLS client certificate.
`require "easy_ssf/rack"` mounts the push endpoint on any Rack framework (Rails, Sinatra,
Hanami, Roda).

See the [README of easyssf-ruby](https://github.com/easyssf/easyssf-ruby#readme).
