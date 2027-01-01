# easyssf-transmitter

A minimal SSF transmitter for Ruby. It is a **proof of concept and not published**: it is built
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
- authenticates receivers with a fixed bearer token or a JWT access token (RFC 9068, `at+jwt`,
  with `exp` required), with read or manage access (`ssf.read`, `ssf.manage`);
- signs one SET per event and stream (RFC 8417, `typ: secevent+jwt`) and delivers it through an
  outbox, **pushed** (RFC 8935) or **polled** (RFC 8936);
- takes events of any type from the application: CAEP, RISC and SCIM Events, and with
  `EasySsf::GenericEvent` the application's own.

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
  the server (RFC 8414). A token that names its holder in `cnf` (a certificate, RFC 8705, or a
  key, DPoP) is refused, as this proof of concept checks neither.
- `ReceiverAuthenticator.any_of(...)` asks several.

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
- **One signing key.** The key is not rotated while the transmitter runs.
- **A failed push is tried again by the clock, not by the order**: SETs may arrive out of order
  after a failure.
- **The push endpoint is a URL the receiver chooses** and the transmitter calls: unless the
  application sets a `PushEndpointPolicy`, a receiver can make the transmitter send a request to
  any `https` host it can reach.
- Not here, and in the Java and Python transmitters: receiver registrations with their limits,
  subject and event mapping, the legacy profile of the drafts before SSF 1.0, verification after
  creation, an inactivity timeout, tokens bound to a certificate or a key, token introspection,
  key rotation, metrics and tracing, an operator API, several nodes on one outbox.
- **Not run against the OpenID conformance suite**: this port has no conformance harness.
