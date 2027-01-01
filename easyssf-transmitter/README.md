# easyssf-transmitter

An SSF transmitter for Ruby, in memory. It is a **proof of concept and not published**: it is built
and tested with the project, marked experimental, and not among the gems easyssf pushes to
rubygems.org (`rake build` leaves it out, and its gemspec names a push host that does not exist).
Its purpose is to use the types of `easyssf-core` from the producing side before easyssf 1.0 fixes
them, and to be something the receiver can be tested against. Its API may change in any release.
The port of [`easyssf-transmitter`](https://github.com/easyssf/easyssf/tree/main/easyssf-transmitter)
of the Java library and of the Python port, on the same terms; `easyssf-core` and
`easyssf-receiver` do not depend on it.

Everything is in the module `EasySsf::Transmitting` (`require "easy_ssf/transmitting"`):
`EasySsf::Transmitter` is the name the receiver has for a transmitter it listens to.

What it does:

- publishes the transmitter metadata (SSF 1.0, section 7), for an issuer with and without a path,
  and its JWK Set;
- lets a receiver create, read, update, replace and delete its stream, read and set its status,
  add and remove subjects, and ask for a verification event (section 8.1); requests are read with
  the strict parser of the core (`StreamRequest.parse`), which names the member it refuses;
- authenticates receivers with a fixed bearer token, a JWT access token (RFC 9068, `at+jwt`,
  with `exp` required) or a token its authorization server is asked about (RFC 7662), bound to
  a certificate (RFC 8705) or a key (DPoP, RFC 9449) or not, with read or manage access
  (`ssf.read`, `ssf.manage`);
- knows what each receiver may get and do from its registration, and tells it about its
  subjects and events in its own terms (subject and event mapping);
- signs one SET per event and stream (RFC 8417, `typ: secevent+jwt`) and delivers it through an
  outbox, **pushed** (RFC 8935) or **polled** (RFC 8936);
- takes events of any type from the application: CAEP, RISC and SCIM Events, and with
  `EasySsf::GenericEvent` the application's own;
- changes its signing key while it runs, speaks the legacy profile of the drafts before SSF 1.0
  to the receivers that need it, and tells metrics and a tracer what it does;
- is operated through an API for the streams and the outbox, behind an authorizer.

## Using it

```ruby
require "easy_ssf/transmitting"

include EasySsf::Transmitting

settings = Settings.new("https://idp.example", events_supported: %w[CaepSessionRevoked CaepCredentialChange])
transmitter = Transmitter.new(settings, EasySsf::Signing::Signer.new(private_key, key_id: "2026-12"))
endpoints = Endpoints.new(transmitter, FixedTokenAuthenticator.new("receiver", access_token))
run EasySsf::Transmitting.rack_app(endpoints) # config.ru: any Rack server, or mounted in a framework

transmitter.start # the drainer of the outbox, on a thread of its own

# when a session ends
transmitter.publish(
  EasySsf::Caep::Event.of("CaepSessionRevoked", { "reason_admin" => { "en" => "Logged out" } }),
  EasySsf::Subjects.iss_sub("https://idp.example", user_id)
)
```

`Settings` is what makes one transmitter differ from another: its issuer, the events it supports
(aliases, URIs, or the name of an event family for all its event types), the delivery methods it
offers, which subjects a stream gets by default (`ALL` but the ones its receiver removed, or
`NONE` but the ones it added), the audience of its SETs. Both the metadata it publishes and how it
behaves follow from them.

`Endpoints#handle` takes a request (`EndpointRequest`: method, URL, headers, body) and returns
status, headers and body (`EndpointResponse`); `rack_app` serves it as a Rack application. Several
transmitters, one per tenant, are given as an Array: a request goes to the transmitter whose
issuer its URL is below.

| Endpoint, below the issuer | |
|---|---|
| `/.well-known/ssf-configuration` (before the path of the issuer) | transmitter metadata |
| `/.well-known/sse-configuration` (before the path of the issuer) | the metadata of the legacy profile, where the transmitter speaks it |
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream; without the colon the examples of the specification have, which some HTTP clients and proxies send percent-encoded. A receiver has the endpoints from the metadata. |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

The metadata and the JWK Set are public documents, and a page of another origin may read them:
they are answered with `Access-Control-Allow-Origin: *`, and a preflight request for them is
answered (CORS), as OpenID Connect Discovery and the draft of SSF 1.1 (section 7.2) recommend.
`Endpoints.new(..., cors_enabled: false)` turns it off. The other endpoints need a token and never
permit a request of another origin.

## What a receiver may do

A `ReceiverAuthenticator` says who is calling and with what access (CAEP Interoperability Profile
1.0, section 2.7): `READ` (`ssf.read`) for reading the configuration and the status of its streams
and for polling them, `MANAGE` (`ssf.manage`) for everything. A request that needs more is
answered with 403 and `insufficient_scope` (RFC 6750, section 3.1), credentials nobody knows with
401. A stream of another receiver is answered like one that does not exist.

- `FixedTokenAuthenticator.new(name, token)` knows one receiver by one bearer token, compared in
  constant time.
- `JwtAccessTokenAuthenticator.new(issuer, keys)` knows the clients of an authorization server by
  its JWT access tokens: typed `at+jwt`, signed with a key of the server, for the issuer of the
  transmitter as audience, with `exp` required, issued to the client itself. The keys are a JWK
  Set or `AuthorizationServerKeys.new(issuer, client)`, which reads them from the metadata of
  the server (RFC 8414).
- `IntrospectionAuthenticator.new(issuer, receivers, introspector)` asks the authorization
  server about every token, see below.
- `ReceiverAuthenticator.any_of(...)` asks several.

## Receiver registrations

A receiver need not be registered: one that is not gets what the transmitter offers to everybody.
A `ReceiverRegistration` limits and describes one receiver of one transmitter:

| | |
|---|---|
| `client_id` | The OAuth 2.0 client the receiver is; `find_by_client_id` finds the registration from the client of an access token. |
| `events` | The event types it may get, out of the ones the transmitter supports: the `events_supported` of its streams. By alias or URI, and the name of an event family for all its event types (`caep`), as in `events_supported` of the settings. |
| `delivery_methods` | The delivery methods it may ask for. |
| `push_endpoint_patterns` | Where the transmitter may push its SETs. A pattern is a URL with scheme, host and path, which a push endpoint has to be exactly; such a URL without a query followed by `*`, which it has to begin with (`https://acme.example/ssf/*`; the query of the endpoint is whatever the receiver chose); or a scheme followed by `://*`, for development. Scheme, host and port are always the ones of the pattern, there is no wildcard for a part of a host, and a pattern that is none of the three, or that no endpoint fits, is refused when it is configured. Asked when a stream is created or changed and again before every push. |
| `audience` | The `aud` of its SETs. |
| `access` | The most it may do, whatever its credentials allow. |
| `min_verification_interval`, `inactivity_timeout` | Its own, in seconds, where they differ from the transmitter's; `0` for no limit. |
| `default_stream_status` | `PAUSED` where a new stream is looked at before it is delivered to and what is published meanwhile is kept, `DISABLED` where it is not. The application enables such a stream with `Transmitter#set_status`. |
| `verify_stream_after_creation`, `verification_regardless_of_status` | See below. |
| `trace_propagation` | Whether its pushes carry the trace context of the transmitter. |
| `profile` | `Profile::SSE_CAEP` for a receiver of the drafts, see the legacy profile. |
| `attributes` | What the application keeps with it. |

```ruby
receivers = InMemoryReceiverRegistrationStore.new
receivers.save(issuer, ReceiverRegistration.new(name: "acme", client_id: "acme-client",
                                                events: ["CaepSessionRevoked"],
                                                push_endpoint_patterns: ["https://acme.example/ssf/*"]))
transmitter = Transmitter.new(settings, signer, registrations: receivers)
```

**Verification.** A receiver may ask for a verification of a stream once in
`min_verification_interval`, a minute by default, which the stream configuration tells it; a
request that comes sooner is answered with 429 and `Retry-After`. With
`verify_stream_after_creation` in the settings, or in the registration of one receiver, a stream
gets a verification event when it was created: nobody asked for it, so it has no `state` and does
not count for the interval. Some receivers wait for that event before they take a stream as
working, Apple Business Manager among them. A pushed stream gets it after
`verify_stream_after_creation_delay`, a second and a half, so that it does not arrive before the
answer that tells the receiver its stream. A verification event follows the status of the stream
like any other event (SSF 1.0, section 8.1.2); with `verification_regardless_of_status` in the
registration of a receiver it is sent to its paused and its disabled stream too, as Keycloak
does, going by section 8.1.4. `Transmitter.new(..., on_verification:)` is told the stream a
receiver asked a verification for.

**Receivers that went quiet.** With `inactivity_timeout` in the settings a stream tells its
receiver how long it may stay away (section 8.1.1), and the transmitter acts when it does: it
pauses the stream, which is the default, disables or deletes it (`inactivity_action`). Activity
is a request of the receiver for the stream: a poll, or a call to the stream management API. A
receiver whose stream was paused or disabled is told with a stream updated event. When a receiver
was last seen is noted at most once in a tenth of the timeout. The drainer looks for quiet
streams with every tick; `expire_inactive_streams` does it on demand.

## Access tokens

`JwtAccessTokenAuthenticator` verifies a JWT access token with the keys of its authorization
server, without asking it: a token that was revoked is accepted until it expires.
`IntrospectionAuthenticator` asks the authorization server about every token (RFC 7662), so a
token may be opaque and one that was revoked is refused from then on:

```ruby
introspector = HttpTokenIntrospector.new(client, "https://login.example/introspect", "transmitter", client_secret)
authenticator = IntrospectionAuthenticator.new("https://login.example", { "acme-client" => "acme" }, introspector)
```

The transmitter authenticates there with `client_secret_basic`, `client_secret_post` or
`client_secret_jwt` (`ClientAuthentication`). A JWT of another issuer is not shown to the
authorization server; `cache_duration:` keeps an answer for a while, and a revoked token is
accepted for that long at most. A fault of the call refuses the token.

For both, a token has to be for the transmitter (`aud` is its issuer, or `audience:`) and issued
to the client itself (`client_credentials_only:`: its `sub` is the client, or what
`client_token_claims:` says, `"preferred_username" => "service-account-{client_id:lowercase}"`
for Keycloak). The client is read from `client_id` or `azp`.

**A token that names its holder in `cnf` is a token for that holder only.**

| The token is bound to | It is accepted |
|---|---|
| nothing | with the `Bearer` scheme |
| a certificate (`x5t#S256`, RFC 8705) | from the caller that presented that certificate in the TLS handshake: `EndpointRequest#client_certificate`, in DER |
| a key (`jkt`, RFC 9449) | with the `DPoP` scheme and one proof for the method and the URL of the request and for this token, signed with that key and not seen before; with `dpop_proof_verifier: DpopProofVerifier.new`, and not at all without |
| something else (`jwk`, `kid`, `jku`, `jwe`, `osc`) | not at all: it cannot be checked here |

`rack_app` takes the certificate from what the server itself says: `puma.peercert` of Puma, or
`SSL_CLIENT_CERT` in PEM. Never from a header of the request, which anyone can send; where a proxy
ends TLS and hands the certificate on in a header, `rack_app(endpoints, client_certificate: ->(env) { ... })`
says how to read it, and the proxy has to remove that header from what it takes in.

`DpopProofVerifier` remembers the proofs it has seen in a `DpopProofStore`, in memory by default;
several nodes need one store for all of them, or a proof is good once per node. The transmitter
gives out no nonce. A proof is signed with an RSA key of 2048 bits or more or an EC key; Ed25519
is not supported, as in the rest of this port.

## Who gets what

By default every stream that delivers the type of an event and follows its subject gets the event
as it was published. An application that knows better says so to the `Transmitter`:

| | |
|---|---|
| `subject_mapper:` | A `SubjectMapper` says how a receiver knows a subject: `to_receiver` gives the `sub_id` of a SET for a stream, pairwise identifiers for instance, or `nil` for a receiver that is not to hear of the subject; `from_receiver` takes a subject a receiver adds or removes back to the one the application publishes, and a subject that is none of the receiver's is answered with 404. `Transmitting.subject_mapper(to_receiver, from_receiver)` makes one of two callables. |
| `event_mapper:` | A callable that says what the payload is for a receiver; `nil` keeps the event from it. A subject inside the payload is mapped with `context.to_receiver(...)`, so that it is the identifier of `sub_id`. `Transmitting.chain_event_mappers` asks several. |
| `event_filter:` | A callable (stream, event type, subject) that decides whether a stream gets an event about a subject at all, whatever its receiver registered. |
| `subject_matcher:` | A callable that names the subjects that stand for the subject of an event, a trust domain for its workloads (`Transmitting.method(:uri_origin_matcher)`), which a receiver may have added or removed. |

A mapper is handed a `MappingContext` with the stream, the receiver, its registration and its
`client_id`. The events about a stream itself, verification and stream updated, are not mapped.

## The signing key

A `Transmitter` takes a `Signing::Signer`, or `SigningKeys` for a key that changes: it signs with
one key and publishes others besides. A key changes in three steps, as a receiver caches the JWK
Set:

```ruby
keys = SigningKeys.new(current_signer, [coming_signer]) # 1. publish the next key ahead
transmitter = Transmitter.new(settings, keys)
keys.rotate(coming_signer)                              # 2. sign with it
keys.retire(current_signer.key_id)                      # 3. when its SETs are delivered or given up
```

`SigningKeys.of_jwk_set(text)` reads them from a JWK Set as a file or a secret holds it: the first
private key signs and all are published, by their public part. A key id names one key for good.

## Operating it

`transmitter.outbox_administration` is the outbox as an operator sees it: `counts(push)` by
status, `dead_letters(push, limit)` with the cause and the error of the last attempt,
`retry(push, ids)` to queue anew what was given up or delivered, with all its attempts, and
`delete(push, ids)`. An entry is named by its stream and its `jti`, as a pair.

`transmitter.stream_administration` is the streams as an operator sees them, of every receiver:
`streams` and `find(stream_id)`, `update_status(stream_id, state, reason:)` which tells the
receiver with a stream updated event and leaves a stream alone that has the status already,
`delete_stream(stream_id)`, `send_verification(stream_id)` and `expire_inactive_streams`. A
stream holds what stands for the header of its pushes: leave it out of what people are shown.

**Who may operate the transmitter** is asked of `Transmitter.new(..., authorizer:)`, anything
that responds to `call` with a `TransmitterOperation` (`stream:read`, `stream:status`,
`stream:delete`, `stream:verify`, `stream:expire`, `outbox:read`, `outbox:retry`,
`outbox:delete`) and an `AuthorizationContext` (the issuer, and the receiver and the stream where
the operation is about one). It returns, or raises `AccessDeniedError` or what the framework of
the application raises. The caller is not handed over: the authorizer reads it from where the
application keeps it.

```ruby
authorizer = lambda do |operation, _context|
  raise AccessDeniedError, operation unless Current.user.permissions.include?(operation.to_s)
end
transmitter = Transmitter.new(settings, signer, authorizer: authorizer)
transmitter.stream_administration.update_status(stream_id, EasySsf::StreamState::PAUSED, reason: "maintenance")

EasySsf::Transmitting.as_system do # a job of the application itself: nobody is asked
  transmitter.outbox_administration.retry(true, ids)
end
```

The two administrations ask it before they do or return anything, and for one stream or entry
also when there is none, so that whoever may not look does not learn whether it is there.
Everything is allowed by default. It is not asked for what a receiver does with its own stream,
nor for the methods of `Transmitter` itself (`set_status`, `verify_stream`, `remove_stream`,
`expire_inactive_streams`), which are for the code of the application. `as_system` holds for the
thread it is entered in, as in Java, and not for a thread that is started inside the block.

`Transmitter.new(..., metrics:)` takes a `TransmitterMetrics` and tells it what was queued, what
a stream did not get and why (`SuppressReason`), what became of every push with its duration,
what was given up, what a poll fetched and settled, and the verifications that were queued and
refused. `Transmitter.new(..., observations:)` takes a `TransmitterObservations`, methods with a
block a tracer puts its spans around: a publication, a SET that is queued, and its push
(`publish`, `queued`, `push`, and `sending` for what the other ports call `send`). What the
tracer hands over when a SET is queued is kept with the SET in the outbox and handed back at its
push. A receiver gets the trace context with its pushes only where its registration says
`trace_propagation`. Neither has an implementation here: subclass `NoopTransmitterMetrics` and
`NoopTransmitterObservations` over OpenTelemetry or Prometheus.

**The header of a push** a receiver asks for (`delivery.authorization_header`) is a secret.
`Transmitter.new(..., secret_store:)` takes a `SecretStore` that keeps it elsewhere, a vault for
instance: the stream then holds what stands for it, and the header is asked for right before
every push. A SET is never pushed without the header its receiver asked for. By default the
header stays with the stream, in clear text (`PlainSecretStore`).

**The streams are changed under a lock** (`Transmitter.new(..., lock:)`, a `TransmitterLock`), so
that the rules across the streams of a receiver hold among several nodes; a change that does not
get it in time is answered with 409. `LocalTransmitterLock` is the one of a process and the
default; several nodes need one of their database or cluster.

## The legacy profile

Some receivers were built against the drafts before SSF 1.0 (the Shared Signals and Events
Framework with CAEP events) and never moved on; Apple Business Manager and Apple School Manager
are. `Settings.new(issuer, profiles: [EasySsf::Profile::SSF_1_0, EasySsf::Profile::SSE_CAEP])`
publishes the legacy metadata at `/.well-known/sse-configuration` next to the one of SSF 1.0,
with the same endpoints, and a receiver whose registration says `profile: Profile::SSE_CAEP` may
name the delivery methods as the drafts did and gets its SETs in their shape: no `sub_id` and no
`txn`, and the subject in the event, the members of a complex subject side by side and a simple
subject as its `user`. Every other receiver gets SSF 1.0, and so does a receiver of the drafts
from a transmitter that does not speak them.

## Delivery

- **Outbox.** A signed SET is written into the outbox (`Transmitter#outbox`) as an entry of its
  stream. A pushed entry is delivered by the drainer, a polled one fetched by its receiver.
- **Push.** A failed push is tried again with a backoff, 1 s, 5 s, 30 s, 2 min, 10 min, 1 h, 6 h
  and 24 h by default, and given up after the ninth attempt (`OutboxSettings`). A receiver that
  answers 429 or 503 with `Retry-After` is waited for, and no attempt is counted. A SET the
  receiver refuses with 400 is given up at once. What was given up is kept for a week
  (`EntryStatus::DEAD_LETTER` with a `DeadLetterCause`), what was delivered for an hour.
- **Poll.** A SET that was acknowledged is delivered; one the receiver reports an error for
  (`setErrs`) is given up and not sent again; one that is neither comes with the next poll.
- **Status.** A paused stream holds its events and delivers them when it is enabled again; a
  disabled one keeps nothing for later (SSF 1.0, section 8.1.2). The events about the stream
  itself go out whatever the status is: `Transmitter#set_status` tells the receiver with a stream
  updated event.
- **Publishing.** An event for a subject goes to the streams that deliver its type and get the
  events of the subject. `idempotency_key:` makes a repeated publication the same SET with the
  same `jti`, which the outbox takes once for as long as it keeps the entry; `txn:` correlates
  the SETs of one occurrence.
- Nothing of a receiver or of an HTTP client is kept with an entry or logged: the last error of a
  push is a status with an error code that is known, or the class of an exception.

Three things a naive implementation gets wrong, and how this one does them:

- **A stream that is disabled and enabled again.** A stream counts its disables as a generation,
  every queued SET carries the generation of the stream its publisher read, and a SET of an
  earlier generation is dropped at the push and at the poll. A poll that drops such SETs reads
  again for the places they took, three times at most, and builds its answer from the last read
  only.
- **Publishing inside a transaction of the application.** `Transmitter.new(..., after_commit:)`
  is given what to do once the transaction has committed, and calls it then, for Active Record
  for instance `->(task) { ActiveRecord.after_all_transactions_commit { task.call } }`. The SET is
  queued at once and kept from the drainer and from polls until then, so it is pushed after the
  commit and not before; a push that fails then is picked up by a later tick of the drainer.
- **Where the transmitter calls out.** It pushes to `https` URLs only, without credentials, a
  fragment or a path that names another place than it looks like (`..`, `%2e`, a backslash),
  unless `Settings#insecure_push_endpoint_urls` names an `http` URL for development, and it asks
  the `PushEndpointPolicy` again right before every push. The metadata and the keys of an
  authorization server are read over `https` only, and an issuer without a host, or with a query
  or a fragment, is refused before any URL is built from it (RFC 8414, section 2).

## Limits

- **Everything is in memory**: streams and undelivered SETs are gone with the process. There are
  no database stores, as this port has none. A SET that was published in a transaction that rolls
  back stays in the outbox, kept from the drainer and from polls for good: the in-memory outbox
  is not part of the transaction.
- **One stream per receiver**, a second `POST` is answered with 409; or, with
  `Settings#stream_per_delivery_method`, one stream that is pushed to and one that is polled,
  which share the event types so that none reaches the receiver twice.
- **Poll requests are answered at once.** `returnImmediately: false` does not make the
  transmitter hold a request.
- **A failed push is tried again by the clock, not by the order**: SETs may arrive out of order
  after a failure.
- **The push endpoint is a URL the receiver chooses** and the transmitter calls: unless the
  application sets a `PushEndpointPolicy`, a receiver can make the transmitter send a request to
  any `https` host it can reach.
- Not here, and in the Java and Python transmitters: stores in a database (streams, subjects,
  outbox, registrations, the lock), and with them several nodes on one outbox; Ed25519 keys.
  `OutboxStore#claim` and `TransmitterLock` are there for a store that several nodes share, but
  only the ones in memory are implemented and tested.
- **Not run against the OpenID conformance suite**: this port has no conformance harness.
