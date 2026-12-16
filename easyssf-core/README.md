# easyssf-core

The vocabulary of the [OpenID Shared Signals Framework](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
for Ruby: Security Event Tokens (`EasySsf::EventToken`, the `EasySsf.new_set` builder), subjects
(RFC 9493, complex subjects, the `scim` format), delivery methods, stream configuration,
transmitter metadata, the event types of SSF, CAEP, RISC and SCIM Events (RFC 9967) with their
aliases, and the typed CAEP, RISC and SCIM events. No dependencies; `require "easyssf/core/signing"`
adds `EasySsf::Signing`, which signs SETs with the jwt gem.

Part of [easyssf-ruby](https://github.com/easyssf/easyssf-ruby#readme); the receiver is
`easyssf-receiver`.
