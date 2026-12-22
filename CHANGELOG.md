# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the other easyssf
libraries.

## [Unreleased]

Aligned with easyssf 0.9.0 for Java, as ported from easyssf-python 0.9.0: a receiver with several
transmitters, and authorization servers that take no client secret. The events of a transmitter
only take effect on the sessions and access tokens of the issuers it is responsible for: **a
transmitter that is not the issuer of the tokens and sessions has to be given that issuer with
`subject-issuers`, its events are ignored otherwise, and a `SessionTerminator` takes the issuers
as an argument.**

### Security

- A verified SET cannot be changed any more, at any depth. `EventToken` was frozen, but the
  Strings, Hashes and Arrays of its claims were not, so a handler could change what the handlers
  after it saw, and with `token.jti.upcase!` the `jti` under which the success of the SET was
  recorded and acknowledged, which left the claim of the SET in progress. An `EventToken` now
  copies its claims and freezes the copy with everything in it; such a change raises a
  `FrozenError`, which fails the handler. **Changed behaviour:** `EventToken#claims`, `#events`,
  `#subject_id` and the payloads of `EventContext#event` are frozen; a handler that changed a
  payload in place has to copy it first (`payload.dup`). The claims a token is built from are no
  longer shared with it.
- `InMemoryJtiDedupStore` keys its entries by the issuer and the `jti` as a pair
  (`EventToken#identity`, new) instead of their joined text, `EventToken#idempotency_key`: the
  issuer `https://idp.example/a` with the `jti` `b::c` and the issuer `https://idp.example/a::b`
  with the `jti` `c` give the same text, so with both as transmitters of one receiver the SET of
  one was skipped as a duplicate of the other's. `idempotency_key` itself is unchanged, as it is
  the key of the other easyssf libraries; its documentation says what it cannot tell apart.
  A handler reads the pair as `EventContext#identity`.
- The events of a transmitter only take effect on the sessions and access tokens of the issuers it
  is responsible for: its own, the `iss` of its SETs, and the ones the receiver is told besides.
  The signature of a SET proves who sent it, not that the sender is responsible for the subject,
  and before a transmitter was trusted for every subject it named. Where an application has
  several transmitters, the identity providers of its tenants for instance, the one of a tenant
  could end the sessions and revoke the tokens of the users of another: with an `iss_sub`
  identifier that names the other issuer, or with an identifier that names none (`email`,
  `phone_number`, `opaque`, `scim`, a session without issuer), which matched the sessions of the
  users of every issuer.
  - `SessionTerminationHandler` and `TokenRevocationHandler` ignore an event whose subject names
    an issuer the transmitter is not responsible for, with a warning.
  - Subjects that name no issuer are matched within the issuers of the transmitter:
    `EasySsf.subject_matches_within?` only matches claims whose `iss` is one of them.
  - **Breaking:** `SessionTerminator#terminate_sessions` and a callable given as
    `session_terminator:` take the issuers as a second argument,
    `terminate_sessions(subject, issuers)`; pass them to `EasySsf.subject_matches_within?`. As in
    the Go and Python ports the argument cannot be overlooked: a terminator that takes the subject
    only is refused with an `ArgumentError` when the receiver is built (a Proc as well, which
    would drop the issuers without a word).
  - **Changed behaviour:** a transmitter that is not the issuer of the tokens and sessions, an SSF
    service next to the identity provider for instance, has to be given that issuer:
    `easyssf.receiver.subject-issuers` (`easyssf.receiver.transmitters.<name>.subject-issuers`),
    `Transmitter#subject_issuers` or `ProcessorOptions#subject_issuers`. Its events were applied
    without before and are ignored otherwise. A session of a login that does not tell its issuer,
    without an `iss` claim, is not matched within issuers.
  - New API: `EventContext#subject_issuers`, `EventContext#subject_issuer?`, the third argument
    of `EventContext.new`, `ProcessorOptions#subject_issuers`, `Transmitter#subject_issuers`,
    `TransmitterConfig#subject_issuers` and `EasySsf.subject_matches_within?`.
- The `transmitter` of `Metrics#set_received` took the `iss` of a rejected SET as it was, which is
  not verified at that point: whoever could reach the push endpoint could create a meter per
  request with made-up issuers. A rejected SET now counts for no transmitter (`nil`) unless its
  `iss` is a transmitter of the receiver. A `Verifier` tells with the new optional `knows_issuer?`
  (`EasySsf::KnowsIssuer`), which `JwtVerifier` and `IssuerRoutingVerifier` implement
  (`Processor#known_issuer`); a verifier of one's own that wraps one of them should pass
  `knows_issuer?` on, or all rejected SETs count for no transmitter.
- The `Authorization` header of the push endpoint could end up in the log and in the health
  details (`stream_registration_error`): the message of a `StreamError` carried the response body
  of the transmitter, and a transmitter that echoes the rejected stream configuration returns the
  `authorization_header` with it. The message now ends with the error code and description of an
  error document only (`err`, `error`, `description`, `error_description`), with the header
  replaced where a description quotes it.


### Changed

- The files follow the Zeitwerk naming convention: the directory is `easy_ssf` after the `EasySsf`
  module and every class and module has the file its name gives (`EasySsf::JwtVerifier` in
  `easy_ssf/jwt_verifier.rb`, `EasySsf::Caep::Event` in `easy_ssf/caep/event.rb`). The gems are
  still loaded with `require` and do not depend on Zeitwerk. The entry points changed with it:
  `require "easy_ssf"` (was `easyssf/core`), `"easy_ssf/signing"` (was `easyssf/core/signing`),
  `"easy_ssf/receiver"` (was `easyssf/receiver`), `"easy_ssf/rack"` (was `easyssf/receiver/rack`)
  and `"easy_ssf/testing"` (was `easyssf/testing`). The constants and their names did not change.
  The examples follow the same layout.
- `easyssf-receiver` and `easyssf-test` require jwt 3.4 or later (`~> 3.4`, was `~> 3.1`): the
  verifier rescues `JWT::SignatureError`, which jwt has from 3.3.0, and reads the SET with the
  `strict_base64url` option of `JWT::EncodedToken`, which it has from 3.4.0. With an older jwt a
  push was answered with 500 (`NameError`).

- **Breaking:** the default of the JWS algorithms accepted for SETs is `RS256`, `RS384`, `RS512`,
  `PS256`, `PS384`, `PS512`, `ES384` and `ES512` (was `RS256` only,
  `EasySsf::DEFAULT_ACCEPTED_ALGORITHMS`): the CAEP Interoperability Profile no longer asks for
  `RS256` and 2048-bit keys, so a transmitter may sign with another algorithm. The keys still come
  from the JWK Set of the transmitter only. Set
  `easyssf.receiver.set-validation.accepted-algorithms: [RS256]`
  (`VerifierOptions#accepted_algorithms`) for the former behaviour. The minimum RSA key size stays
  at 2048 bits.
- `ES256`, on a 256-bit elliptic curve, which draft-jones-jose-update-alg-recommendations
  deprecates for JOSE, is logged with a warning where it is used: in the accepted algorithms for
  SETs, where it still has to be configured, and for a client assertion (`private_key_jwt`) signed
  with a key of the curve P-256.
- A SET whose `jti` is longer than 255 characters is rejected as `invalid_request`
  (`EasySsf::MAX_JTI_LENGTH`). The database stores of the other ports keep the `jti` in a column
  of that length, so such a SET could neither be remembered nor acknowledged there.
- **Breaking:** a poll response has to be one: a JSON object with a `sets` member that is a JSON
  object, empty if there are no SETs (RFC 8936, section 2.3), see Fixed. An answer with status
  `200` and an empty body, another document, no `sets` or a `sets` that is an array or a string
  fails the poll like a failed request, where it was taken for "no SETs" before. For a transmitter
  that answers a poll without SETs with an empty body or without `sets`, against the RFC, set
  `easyssf.receiver.poll.allow-empty-response: true` (`PollerOptions#allow_empty_response`); the
  first such answer is logged with a warning. A `sets` that is not a JSON object fails the poll in
  any case.
- A stream the receiver manages with push delivery and an `Authorization` header
  (`easyssf.receiver.push.expected-auth-header`) is updated at the transmitter on every start,
  unless the transmitter returns that very header in the stream configuration, see Fixed.
  Transmitters keep the header to themselves as a rule, so expect one `PATCH` of the stream per
  start where the stream was only looked up before.
- A `401` from the stream management or poll endpoint is answered with a second request only when
  the `Authorizer` of the transmitter authorizes the request differently after `invalidate`. A
  configured access token was sent twice before, to be refused twice.
- A user event of `TokenRevocationHandler` (`easyssf.receiver.revocation.user-event-types`) whose
  subject only names a session revokes that session, where it revoked nothing before; with a
  user in the subject it revokes all tokens of the user as before.
- A SET of a poll response that cannot be processed for a reason nobody expected, a store that
  fails for instance, shows in `Poller#last_poll_error` (`poll_error` of the health) although the
  poll succeeded; it is left unacknowledged and the SETs that came with it are processed, as
  before.
- `InMemoryTokenRevocationStore` removes expired revocations at most once a minute, or once per
  `ttl` if that is shorter, see Fixed. They are no longer answered from the moment they expire,
  as before, and do not count for a revocation of the same subject that follows.
- `Transmitter#stop` stops the stream registrar whatever the poller did; a failure of the poller
  is raised after.
- `examples/example-oidc-client`: `Sessions#terminate_sessions` takes the issuers and matches
  with `EasySsf.subject_matches_within?`.
- `easyssf-test`: the token endpoint of the `TestTransmitter` answers a wrong grant of an
  authenticated client with `400` and `unsupported_grant_type` (was `401`), and a client it
  refuses with an `error_description`.

### Added

- The receiver can authenticate at the token endpoint with a JWT signed with its private key,
  `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523):
  `ClientCredentialsTokenProvider.with_private_key_jwt` for an RSA or EC key (an `OpenSSL::PKey`),
  with `ClientCredentialsOptions#client_assertion_algorithm` and `#client_assertion_audience`. In
  the configuration: `easyssf.receiver.oauth2.client-authentication-method: private-key-jwt` and
  `easyssf.receiver.oauth2.private-key-jwt.*` (`private-key`, `private-key-password`, `key-id`,
  `algorithm`, `audience`). The key is a PEM file or the PEM content, encrypted or not
  (`EasySsf.load_private_key`, `EasySsf.parse_private_key_pem`, `EasySsf::ClientAssertionSigner`).
- The receiver can authenticate with a JWT it is given instead of one it signs (RFC 7523, section
  2.2), for platforms that issue a token for the workload, such as the projected service account
  token of a Kubernetes pod: `ClientAssertionProvider`, the duck type to obtain the assertion
  (anything that responds to `call` is one too, `ClientAssertionProviderFunc`),
  `FileClientAssertionProvider`, which reads it from a file for every token request, and
  `ClientCredentialsTokenProvider.with_client_assertion`, where the client id is optional. In the
  configuration: `client-authentication-method: client-assertion` with
  `easyssf.receiver.oauth2.client-assertion.file` or the `client_assertion_provider:` of
  `Receiver.new`.
- The receiver can authenticate with its TLS client certificate, OAuth 2.0 Mutual-TLS Client
  Authentication (RFC 8705, `tls_client_auth` and `self_signed_tls_client_auth`):
  `ClientCredentialsTokenProvider.with_tls_client_authentication`, which sends `client_id` and no
  secret, and `client-authentication-method: tls-client-auth`, which needs no `client-secret`.
  The certificate is the one of the `Faraday::Connection` given as `http_client:`, which also
  calls the transmitter, so certificate-bound access tokens (RFC 8705, section 3) work at the
  stream management and poll endpoints. There is no `easyssf.receiver.http.ssl.bundle` as in the
  Java starter.
- `OAuth2Config#authentication_method` and the constants `EasySsf::CLIENT_SECRET_BASIC`,
  `CLIENT_SECRET_POST`, `PRIVATE_KEY_JWT`, `CLIENT_ASSERTION` and `TLS_CLIENT_AUTH`; the method
  names are accepted with `-` or `_`.
- A push endpoint per transmitter, next to the one for all of them.
  `easyssf.receiver.push.endpoints: per-transmitter` gives every transmitter that delivers by push
  an endpoint at the endpoint path followed by its name, `/ssf/push/default` and
  `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`, the default, changes
  nothing. `Receiver#push_endpoints` are the endpoints the setting asks for by their path, served
  by the new `EasySsf::Rack.push_endpoints_app` (`EasySsf::Rack::PushEndpointsApp`) and by
  `EasySsf::Rack.push_app_for`, and `Receiver#push_handler_for(name)` is the endpoint of one
  transmitter. The endpoint of a transmitter checks the `expected-auth-header` of that transmitter
  before it reads the body, which the shared endpoint of a receiver with several transmitters
  cannot, and rejects a valid SET of another transmitter of the receiver with `invalid_issuer`. A
  name that is not the one of a transmitter that pushes is answered with `404`. In the handler:
  `PushHandler#authenticate_for`, `#handle_for` and `#for_transmitter`, and the duck type
  `EasySsf::PushEndpoint`, which `EasySsf::Rack::PushApp` takes.
- `PushHandler#authenticate` checks the `Authorization` header of a push request before its body
  is read. `EasySsf::Rack::PushApp` calls it first, so a caller without the expected header no
  longer makes it read a body of up to 256 KiB. With several transmitters the expected header
  depends on the issuer of the SET and the body is still read first.
- `StreamVerification#pending_state_lifetime` (`EasySsf::DEFAULT_PENDING_STATE_LIFETIME`, 5
  minutes), its `clock:` and `EasySsf::MAX_PENDING_VERIFICATION_STATES`: how long, and for how
  many at a time, the answer to a verification request is waited for, see Fixed.
- `PollerOptions#allow_empty_response` and `easyssf.receiver.poll.allow-empty-response`, see
  Changed.
- `EasySsf::DEFAULT_ACCEPTED_ALGORITHMS`, `MAX_JTI_LENGTH`, `FLUSH_TIME`, `VerifierOptions#logger`,
  `ClientCredentialsOptions#logger`, `HttpResponse#sent` and
  `EasySsf.has_desired_authorization_header?`.
- `easyssf-test`: `TestTransmitter#push_authorization_header(stream_id)` returns the
  `Authorization` header the receiver set for a stream, which the stream configurations the test
  transmitter returns do not contain; `publish_jwks` publishes keys of any type
  (`EasySsf::Testing.public_jwk`); `require_private_key_jwt`, `require_client_assertion` with
  `sign_client_assertion`, and `require_client_certificate` make the token endpoint authenticate a
  client without a secret, `require_client_secret` restores the default and
  `client_authentication_failures` tells why a client was refused. For mutual TLS,
  `EasySsf::Testing.new_tls_identity` makes self-signed certificates (`TlsIdentity`) and
  `TestTransmitter#start_tls` serves the transmitter over TLS on a loopback port (`TlsServer`,
  closed at the end of the block), with `server.client(identity)` for the receiver (`TlsAdapter`);
  the access token is then bound to the certificate (RFC 8705, sections 2 and 3). With them the
  receiver is tested from the token request to an acknowledged SET with the three methods.
- `easyssf-core`: the vocabulary of the Shared Signals Framework, ported from easyssf-python:
  SETs (`EventToken`, `SetBuilder`), subjects (RFC 9493 and complex subjects), event types with
  aliases, the typed CAEP, RISC and SCIM events, `StreamConfiguration`, `TransmitterMetadata`, and
  `EasySsf::Signing` for signing SETs.
- `easyssf-receiver`: the receiver, ported from easyssf-python on threads instead of asyncio:
  verification, de-duplication, push and poll delivery, stream management, typed handlers, token
  revocation, session termination, metrics, `ReceiverConfig`, `Receiver`, and the Rack
  integration `easy_ssf/rack`.
- `easyssf-test`: `EasySsf::Testing::TestTransmitter`, an in-process transmitter behind a Faraday
  adapter, with `eventually`, `during`, `ManualClock` and the signing helpers.
- `examples/`: a resource server that rejects access tokens of revoked sessions, an OIDC client
  that ends its local session, and a directory mirrored from SCIM Events, on Sinatra and Puma,
  with the Keycloak setup of the other easyssf repositories.

### Fixed

- A poll endpoint that answers with something else than a poll response no longer looks healthy.
  A `200` with `{"sets": []}`, with `{}` or without a body counted as a poll that found no SETs:
  the time of the last successful poll moved on, the health stayed healthy and the metrics
  counted a success, while the transmitter delivered nothing. Such an answer now fails the poll
  with a message that names RFC 8936, shows in `Poller#last_poll_error` and counts as a failure.
  The acknowledgements the request carried stay pending and are sent again, as nothing tells that
  the transmitter took them.
- `Poller#stop` sends all pending acknowledgements, not only the first batch. A request carries
  at most `max_ack_batch` of them, 1000 by default, and the flush on stop made one request, so
  with more pending the rest was lost with an in-memory store and the transmitter delivered those
  SETs again. The poller now sends batch after batch, for `EasySsf::FLUSH_TIME` (5 seconds) at
  most, which also bounds every request, and stops when a request fails or leaves as many pending
  as before.
- With long polling, a SET that could not be handled (a failing handler, another instance at work
  on it) made the poller send the next request at once, again and again, as the transmitter
  returns such a SET immediately. The poller now waits the interval unless a SET was acknowledged
  or reported.
- A changed `easyssf.receiver.push.expected-auth-header` did not reach an existing stream: the
  registrar reused a stream with the desired delivery and events without sending the header, the
  transmitter went on sending the former one and every push was answered with `401`.
- A verification SET that was delivered again, after a handler failed on it or as a duplicate, was
  rejected with `invalid_state` when another verification was pending or
  `reject_unrequested_state` was set: its state was used up by the first delivery. An answered
  state is now accepted again for the lifetime of a verification request.
- A verification request that was never answered made `StreamVerification` reject every later
  verification event with another `state` as `invalid_state`, until the application was
  restarted. With several instances that is the rule rather than the exception, as the answer may
  be pushed to another instance than the one that asked. A request is now forgotten after 5
  minutes, and at most 100 are waited for at a time.
- `InMemoryTokenRevocationStore` no longer goes through all revocations with every new one, which
  made a burst of revocations take quadratic time.
