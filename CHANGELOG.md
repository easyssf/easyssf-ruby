# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the other easyssf
libraries.

## [Unreleased]

Aligned with what easyssf for Java ships next as 0.10.0 (its `Unreleased`), as ported from
easyssf-python: policies on top of verification with a maximum age, families of event types,
typed events and event actions, a stream request of its own, and no URL of a transmitter in a
message or a log. **A `logout-user` event ends the session it names as well, and messages that
named a URL or quoted another error have changed.** The entries of 0.10.0 come first in each
section.

Before that, aligned with easyssf 0.9.0 for Java, as ported from easyssf-python 0.9.0: a receiver with several
transmitters, and authorization servers that take no client secret. The events of a transmitter
only take effect on the sessions and access tokens of the issuers it is responsible for: **a
transmitter that is not the issuer of the tokens and sessions has to be given that issuer with
`subject-issuers`, its events are ignored otherwise, and a `SessionTerminator` takes the issuers
as an argument.**

### Security

- URLs that the other side provides are no longer named in messages and logs, and text of
  somebody else is no longer quoted. A transmitter may put a token into the URL of its poll
  endpoint, and that URL was written to the log and to `Poller#last_poll_error`, which a health
  check shows.
  - The messages about a failed poll, a failed stream management request, a response that is too
    large, an endpoint or a redirect the `UriPolicy` refuses and the JWK Set say what failed and
    not where: "Poll request failed with status 503", "GET at the configuration endpoint of the
    transmitter failed with status 403: access_denied". The line about the stream that is used
    has no delivery endpoint.
  - A URL of the configuration, the issuer, the metadata locations derived from it and the token
    endpoint, is still named, without query, fragment and user information
    (`EasySsf::Uris.for_message`).
  - An exception that is not one of easyssf, of an HTTP client, a parser, a store or a handler,
    is named by its class where a message is kept or logged, as its message may quote the URL it
    called (`EasySsf::Uris.reason_of`): in `TransmitterUnavailableError`, `StreamError`,
    `PollError`, `HandlingError` and `StoreError`, and in the lines of the processor, the poller,
    the stream registrar and the receiver. The exception stays the `cause`. An exception of
    easyssf says it in its own words only if easyssf raised it.
  - Of an error response of the transmitter the error code is taken if it is one of RFC 8935, RFC
    6749 or RFC 6750 or of the transmitter of easyssf (`EasySsf.known_error_code`), and not the
    description. `IssuerMismatchError` no longer quotes the issuer a transmitter returned; it is
    at `error.stream`.
  - The issuer of a transmitter, its endpoints and the push endpoint of a stream are refused with
    user information (`https://user:password@host/`): nothing of SSF needs a password in a URL,
    and RFC 9110, section 4.2.4 deprecates it. What a peer sent is read leniently: a push endpoint
    with user information is one that is not named.
- A SET that holds text that is not Unicode, an escaped surrogate without its pair such as
  `"\uD800"` (RFC 8259, section 8.2), in its header or anywhere in its claims, is rejected as
  `invalid_request`. The json gem refuses such a document since version 2.10; the check of the
  verifier holds for the versions before it, which hand the text on as a String that is no valid
  UTF-8.
- A SET whose `jti` holds the character U+0000 is rejected as `invalid_request`. It is Unicode
  and JSON writes it as `\u0000`, so this is a limit of the receiver like the 255 characters of a
  `jti`, not a rule of a specification: PostgreSQL keeps it in no text column.
- A SET with an event whose name in `events` is empty or blank is rejected as `invalid_request`
  (RFC 8417, section 2.2: the name of an event is a URI). It was accepted before, and the event
  without a type was handed to the handlers next to the real ones.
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

- **What a receiver asks of a stream is a type of its own, `StreamRequest`.** Until now
  `StreamConfiguration` was both the request of a receiver and the answer of a transmitter.
  `StreamConfiguration.push(...)` and `poll(...)` are `StreamRequest.push(...)` and `poll(...)`
  with the same arguments; `StreamRegistrar.for_managed_stream`, `StreamClient#create_stream` and
  `#replace_stream` take a `StreamRequest`, and `StreamClient#update_stream(stream_id, changes)`
  takes one as well: `StreamRequest.new(description: "...")` in place of
  `{ "description" => "..." }`. The old forms keep working for one release with a deprecation
  warning (`Warning[:deprecated]`, `ruby -W:deprecated`) and are removed in 0.11.0: the two of
  `StreamClient` that take a `StreamConfiguration` send all its members as they are, and so does
  the registrar when it creates the stream; when it updates one, it sends the delivery, the
  events and the description. A `StreamRegistrar` for a managed stream needs a request with a
  delivery.
- Where an application lists event types, `stream.events-requested` and `StreamRequest`, a name
  that is no event type is refused: not an absolute URI, no alias and not the name of an event
  family. It was passed on as it is, so a misspelled alias was requested of the transmitter as an
  event type that is no URI. For the same reason an alias is registered for an absolute URI only
  (`EventTypes.register_alias`, `event-aliases`): a text with a colon that is no URI was taken.
- **`logout-user` events end the session they name as well.** An event that logs the user out
  (`CaepCredentialChange` by default, `session-termination.user-event-types`) and names a session
  ends that session by itself, and then the sessions of the user if it names one: until now the
  session stayed open where the event named no user, or where the terminator did not find the
  user in it. A `SessionTerminator` is called twice for such an event.
- `session-termination.session-event-types` and `user-event-types` are deprecated in favour of
  `event-actions`, still work, and are removed in 0.11.0: a list that is set replaces the events
  mapped to its action. An event type of both lists keeps logging the user out.
- The client assertion of `private-key-jwt` has the claim `nbf`, the time it was issued at
  (optional in RFC 7523, listed by Microsoft Entra ID). An authorization server that validates
  `nbf` and whose clock is behind the receiver's by more than it tolerates refuses the assertion
  as not yet valid, where it took it before.
- The error messages that named a URL of the transmitter or quoted another exception say it
  differently, see Security; code that matched them has to match classes, `status` and `cause`.
  `ErrorCode` moved to `easyssf-core` and is the same constant.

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
- `examples-receiver/example-oidc-client`: `Sessions#terminate_sessions` takes the issuers and matches
  with `EasySsf.subject_matches_within?`.
- `easyssf-test`: the token endpoint of the `TestTransmitter` answers a wrong grant of an
  authenticated client with `400` and `unsupported_grant_type` (was `401`), and a client it
  refuses with an `error_description`.

### Added

- **A minimal transmitter, not published.** The gem [`easyssf-transmitter`](easyssf-transmitter)
  (`require "easy_ssf/transmitting"`, module `EasySsf::Transmitting`) is a proof of concept, as in
  the Java and Python repositories: transmitter metadata with CORS for the public documents,
  stream management read with the strict parser of the core, verification, receivers
  authenticated by a fixed bearer token or a JWT access token (RFC 9068) with read or manage
  access, and poll and push delivery of signed SETs through an outbox, everything in memory.
  With what the Python transmitter has besides, but for its stores in a database: receiver
  registrations (`ReceiverRegistration`), subject and event mapping, the legacy profile of the
  drafts before SSF 1.0, verification after creation, an inactivity timeout, a key that changes
  while the transmitter runs (`SigningKeys`), a `SecretStore` for the header of pushes, the lock
  of the streams as a `TransmitterLock`, metrics and observations, the administration of streams
  and outbox behind an authorizer, access tokens that are bound to a certificate (RFC 8705) or a
  key (DPoP, RFC 9449), and token introspection (RFC 7662). A
  SET queued for a stream before it was disabled is not delivered after it is enabled again, a SET
  published in a transaction is pushed after its commit, and the transmitter calls out to `https`
  only. It exists to use the types of `easyssf-core` from the producing side before 1.0 and to
  test the receiver against something real. It is built and tested with the project and not
  pushed to rubygems.org; nothing published changes.
- **Transmitter examples, and `examples` is `examples-receiver` now.** The three receiver
  examples moved from `examples/` to [`examples-receiver/`](examples-receiver), as in the Python
  repository; nothing about them changed but the paths in their READMEs.
  [`examples-transmitter/`](examples-transmitter) is new: `example-transmitter`, an application
  on Sinatra that publishes a CAEP session revoked event when a session ends, and
  `example-wise-transmitter`, a trust domain authority that publishes the events of the OpenID
  WISE profile (draft). Both use the unpublished `easyssf-transmitter` and are not published
  either.
- `StreamConfiguration#satisfies?` compares the `authorization_header` of a push delivery in
  constant time, as the push endpoint does with the header of a request: the receiver asks it
  whether the stream a transmitter returned is the one it wants, with the header it expects.
  So does the stream registrar where it decides whether to send the delivery again
  (`EasySsf.has_desired_authorization_header?`). And what `MaxAgePolicy` takes for the start of the URIs of event types has to begin with the
  scheme of a URI: `foo/` is refused by `MaxAgePolicy.new(by_namespace:)`, by `of_names` and in
  `set-validation.event-max-age`, as it is the start of no event type and would be a limit for
  nothing. Both as in easyssf for Java and Python.
- **Policies on top of verification.** `SetPolicy` is what a receiver demands of a SET beyond
  what makes it a valid SET of its transmitter: `JwtVerifier#add_policy`, `#policies` and
  `#remove_policy`, `VerifierOptions#policies`, `EasySsf.with_policies` (a `PolicyVerifier`)
  around a verifier of another kind, and `Receiver.new(config, policies: [...])`. A policy
  refuses with one of the error codes of RFC 8935, section 2.4, for which `ErrorCode` now has
  `ACCESS_DENIED` and `AUTHENTICATION_FAILED` as well. `MaxAgePolicy` is the one for the age of a
  SET (`iat`), by event type, by the longest namespace its URI starts with, by family, and for
  all events; the receiver makes it of `set-validation.max-age` and
  `set-validation.event-max-age.<event, namespace or family>`. Nothing is refused by default, and
  a limit for a name that is no event type, family or namespace fails the start.
  `EasySsf.apply_policies(verifier, policies)` gives the verifier a transmitter ends up with each
  policy it does not have yet; two `MaxAgePolicy` with the same limits are equal, and no verifier
  loses a policy.
- **Families of event types can be registered.** `EventFamily` names the event types of a
  specification, or of an application, by what their URIs begin with: `SSF`, `CAEP`, `RISC` and
  `SCIM` are its constants, `EventFamily.register(name, namespace)` adds one, which is then found
  like the others (`EventFamily.of(uri)`, `.named(name)`, `EventTypes.family_of`). That is how
  the event types of a profile that is still a draft are named together, OpenID WISE for
  instance. A family names its event types with `register_event_types("workload-disabled")`,
  each of which gets the alias the built-in ones have (`WiseWorkloadDisabled`), and its name
  stands for all of them where several are listed (`EventTypes.resolve_all`,
  `stream.events-requested`). A name or namespace that is taken is refused, and a name is a
  family or an alias, never both. In the configuration: `event-families.<name>`.
- `EventTypes.resolve_name` finds the event type a configuration names: a URI, an alias, or an
  alias in another case if only one alias is written that way, as an environment variable has
  it. Also `EventTypes.of_family`, `deliverable`, `check_family` and `check_family_event_type`.
- `Settings` in `easyssf-core` is what an application settles once for all of easyssf in it,
  the families and aliases: `check` says what would be refused, `apply` registers them, and a
  `SettingsError` names the setting and the entry. `ReceiverConfig#settings`.
- **Typed events.** `Event` is what the events of all families have in common (`event_type`,
  `alias_name`, `payload`, `initiator`); `Caep::Event`, `Risc::Event` and `Scim::Event` include
  it, and there are two new ones: `StreamEvent` for the verification and the stream updated
  event, and `GenericEvent` for event types the library has no model of, with
  `GenericEvent.builder` and its methods for the members CAEP defines for all its events.
  `EventContext#events` gives the events of a SET as these types, `events(Caep::Event)` those of
  one, and `EasySsf.for_events(type, handler)` makes a handler that is called for each
  (`TypedEventHandler`), which refuses a type the receiver makes no events of.
  `EasySsf.events_of(token)`, `InitiatingEntity`.
- **Event actions.** `easyssf.receiver.event-actions` maps an event type to what it does:
  `terminate-session`, `logout-user` or `require-authentication` for the sessions of an
  application that gave the receiver a `SessionTerminator`, and in any application `log`
  (`LoggingEventAction`), `ignore`, or the name of an `EventAction` given with
  `Receiver.new(config, event_actions: [...])`. `require-authentication` takes the login out of
  a session and keeps the session where the terminator is a `SessionReauthenticator`, and ends
  it otherwise. `EventActionHandler`, `EasySsf.resolve_action_names`, `UnknownEventTypeError`,
  `ReceiverConfig#resolved_event_actions`; `SessionTerminationHandler` takes
  `reauthentication_event_types:` and `logged_event_types:`.
- `StreamRequest`, `StreamDelivery` and `StreamConfiguration.of` in `easyssf-core`, for both
  sides of the stream management API (SSF 1.0, section 8.1.1): a receiver builds a request, a
  transmitter reads one strictly with `StreamRequest.parse`, which names the member it refuses
  (`StreamRequestError#member`), and completes it to a configuration. Members a transmitter
  defines for itself are sent as they are (`properties:`, `with_property`) and compared by
  `StreamConfiguration#satisfies?`, numbers as JSON numbers; a property that is `nil` is one
  that is not there. `StreamConfiguration` gained `delivery`, `request`,
  `min_verification_interval`, `inactivity_timeout`, `satisfies?` and
  `mismatch_of_transmitter_supplied`; the `Authorization` header of a push delivery is left out
  of `inspect`.
- `Profile` names the version of the protocol two sides speak, `SSF_1_0` and `SSE_CAEP` for the
  drafts before it; `DeliveryMethod#legacy_uri` and `from_uri` know the names the drafts had for
  push and poll, so a stream configuration with a legacy name is push or poll.
- `StreamState`, the three values of a stream status, and on `StreamStatus` `state`, `enabled?`,
  `paused?`, `disabled?`, `from_claims` and `claims`. `status` stays text.
- `SpecVersion` and `TransmitterMetadata#version`; `TransmitterMetadata.of` writes the metadata
  of a transmitter, `parse` and the lenient `from_claims` read it.
- `EventToken.parse(claims)` reads a SET from its claims and says which claim is missing.
- `private-key-jwt` for an authorization server that finds the key of the client by its
  certificate, Microsoft Entra ID for instance:
  `ClientCredentialsTokenProvider.with_private_key_jwt(..., certificate:)` and
  `oauth2.private-key-jwt.certificate` make the client assertion name the certificate in its
  `x5t#S256` header (RFC 7515, section 4.1.8). A certificate that is not the one of the private
  key is refused. `EasySsf.load_certificate`. Not yet tried against an Entra tenant.
- `Unicode` in `easyssf-core` tells whether text is Unicode and makes a text storable; `Uris`
  has `for_message`, `user_information?`, `reason_of` and `loopback?`.
- `StorableIssuerChecker`: a `JtiDedupStore` or `PollAckStore` that responds to
  `require_storable_issuer(issuer)` is asked about the issuer of every transmitter when the
  receiver starts.
- `easyssf-test`: `TestTransmitter#sign_set` and `Testing.sign` take the claims as JSON text,
  which is signed as it is; `require_private_key_jwt` takes a certificate or a `TlsIdentity` and
  then finds the key by the `x5t#S256` header of the assertion (`Testing.certificate_jwk`).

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

- A poll no longer calls a failing handler up to a hundred times in a row. While the transmitter
  said `moreAvailable`, the poller asked for the next batch although no SET of the last one could
  be acknowledged or reported: these come back with the next request (RFC 8936, section 2.4).
  More is now only asked for after a request settled a SET, and a SET that could not be settled
  is handled once per poll.
- A polled SET whose `jti` the acknowledgement store of an application could not keep, one of
  more than 255 characters, with U+0000 or empty, or one listed under such a key, was delivered
  again for good: the report of its rejection could not be recorded. The poller keeps such a
  report in memory until a request carried it, for at most 100 SETs and a `jti` of up to 8192
  characters, under the transmitter or endpoint it belongs to, so that it is never sent to
  another one. The description of every report has U+0000 and what is not Unicode replaced by
  U+FFFD. Log messages show the first 64 characters of such a `jti`.
- A poll response with an escaped surrogate that has no pair failed the whole poll, every time,
  and with it every other SET of the transmitter: the json gem refuses such a document. The
  poller reads it with those escapes replaced; the SET under a key that was changed that way is
  neither handled nor reported. (The Java and Python libraries report it under its key.)
- A poller that stops does not send its pending acknowledgements while the transmitter asked it
  to wait with `Retry-After`; they stay pending, as after any flush that does not get through.
- `Caep::PayloadBuilder#reason_admin` and `#reason_user` changed the Hash a `claim` before had
  given; they copy it now.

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
