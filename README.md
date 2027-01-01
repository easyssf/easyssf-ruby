# easyssf-ruby

Building blocks for the
[OpenID Shared Signals Framework (SSF)](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
in Ruby, for applications that receive security events: a **receiver** library on plain threads
that mounts on any Rack framework (Rails, Sinatra, Hanami, Roda, a bare `config.ru`), and an
in-process **test transmitter**. A port of [easyssf for Java](https://github.com/easyssf/easyssf),
following the layout of [easyssf-go](https://github.com/easyssf/easyssf-go),
[easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet),
[easyssf-rust](https://github.com/easyssf/easyssf-rust) and
[easyssf-python](https://github.com/easyssf/easyssf-python); the six share their configuration
keys and the names of their tests.

**Turn a Ruby application into an SSF receiver without implementing SET validation, metadata
discovery, PUSH and POLL delivery, stream management and replay protection yourself.** Reacting to
a security event is a block. This `config.ru` is a complete receiver, `bundle exec rackup`:

```ruby
# config.ru
require "easy_ssf/rack"

session_revoked = lambda do |event|
  subject = event.subject
  # end what you hold for subject.session_id or subject.sub
end

config = EasySsf::ReceiverConfig.from_hash(
  {
    "transmitter-issuer" => "https://idp.example/realms/demo",
    "expected-audience" => "https://my-app.example",
    "push" => { "expected-auth-header" => "Bearer s3cr3t" } # what the transmitter was told to send
  }
)
receiver = EasySsf::Receiver.new(config, handlers: [EasySsf.for_event("CaepSessionRevoked", session_revoked)])

map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) } # POST /ssf/push
run ->(_env) { [404, { "content-type" => "text/plain" }, ["not found\n"]] } # your application
```

A receiver that registers its stream or polls is started as well: `receiver.start` when the
application starts, `receiver.close` when it stops, or `EasySsf::Rack.start(receiver)` for both.
See [Rack](#rack), [Rails](#rails) and [Sinatra](#sinatra).

Version 0.10.0.dev, at feature parity with the core and the receiver of what
[easyssf for Java](https://github.com/easyssf/easyssf) ships next as 0.10.0:
the version follows the other easyssf libraries, and below 1.0 a release may break the API when
the [CHANGELOG](CHANGELOG.md) says so. Ruby 3.3 or later, Apache-2.0. What the
port lacks compared to the Java and Python libraries is listed under
[Compatibility with the other ports](#compatibility-with-the-other-ports).

## Gems

One Bundler workspace, one `EasySsf` module:

| Gem | Require | Holds |
|---|---|---|
| `easyssf-core` | `easy_ssf` | The vocabulary: SETs (`EasySsf::EventToken`, the `EasySsf.new_set` builder), subjects (`EasySsf::Subject`, the constructors in `EasySsf::Subjects`), delivery methods, stream configuration, transmitter metadata; `EasySsf::EventTypes` the event type URIs with aliases; `EasySsf::Caep`, `Risc`, `Scim` the typed events. No dependencies. `require "easy_ssf/signing"` adds `EasySsf::Signing`, which signs SETs and needs the jwt gem |
| `easyssf-receiver` | `easy_ssf/receiver` | The receiver: verification, de-duplication with a lease, push and poll, stream management, typed handlers, token revocation, session termination, metrics; `EasySsf::ReceiverConfig` and `EasySsf::Receiver`, which assembles a receiver from it. `require "easy_ssf/rack"` adds `EasySsf::Rack`: the push endpoint and the health as Rack applications, `RevocationMiddleware`, `revocation_guard`, `start`. Depends on jwt and faraday |
| `easyssf-test` | `easy_ssf/testing` | `EasySsf::Testing::TestTransmitter`: signs SETs, serves metadata and the JWK Set, issues tokens, emulates stream management and the poll endpoint, in-process through the `Faraday::Connection` it hands out, no socket involved; `eventually`, `during`, `ManualClock` and signing helpers |

Everything public is a constant or a module function of `EasySsf`. The files follow the Zeitwerk
naming convention, one class or module per file named after it: `EasySsf::JwtVerifier` is
`easy_ssf/jwt_verifier.rb`, `EasySsf::Caep::Event` is `easy_ssf/caep/event.rb`. They are loaded
with plain `require`, the gems do not depend on Zeitwerk. Absent values are `nil`, never
`""`; durations are numbers of seconds; times are `Time` in UTC; raw claims are Hashes with String
keys, as `JSON.parse` returns them.

## What it does

- **Verifies a SET** (RFC 8417): signature against the transmitter's JWK Set, `typ`, `iss`, `aud`,
  `jti`, `iat`, `events` and the top-level `sub_id` SSF 1.0 requires. Rejections carry the error
  codes of RFC 8935 (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`).
  The jwt gem checks the signature only; every claim rule is the library's, because a SET has no
  `exp` and a JWT library's claim validation is made for access tokens.
- **Caches the JWK Set** and fetches it again when a SET names a key it does not know, rate
  limited so that bogus SETs cannot make the receiver flood the transmitter.
- Accepts only asymmetric signature algorithms, by default `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512`, and RSA keys of at least 2048 bits. `ES256`, on a 256-bit
  elliptic curve, which is being deprecated for JOSE, is accepted when
  `set-validation.accepted-algorithms` lists it, with a warning. Ed25519 (`EdDSA`) is not
  supported yet. A `jti` of more than 255 characters or with the character U+0000, which the
  database stores of the other ports could not keep, is rejected; so is a SET with text that is
  not Unicode (an escaped surrogate without its pair, RFC 8259, section 8.2) anywhere in its
  header or claims, and one with an event whose name is empty (RFC 8417, section 2.2).
- Applies **policies**, what a receiver demands of a SET beyond its validity: a maximum age by
  event type, namespace or family (`set-validation.max-age`, `event-max-age`), and the policies
  of the application, see [Policies](#policies).
- Resolves **subjects** (RFC 9493): every simple format, complex subjects, aliases, the `scim`
  format, and the conventions of early SSF drafts and of Keycloak behind explicit modes.
- Knows the **event types** of SSF, CAEP, RISC and SCIM Events (RFC 9967) by URI and by alias
  (`CaepSessionRevoked`), and lets you register aliases for vendor specific types and **families**
  of event types of your own or of a profile that is still a draft, see
  [Event types of your own](#event-types-of-your-own). The **typed
  handlers** `CaepHandler`, `RiscHandler` and `ScimHandler` dispatch by kind with typed access to
  the payload (`event.credential_type`, `event.reason_admin`, `event.data`).
- **Receives pushed SETs** (RFC 8935): checks the transmitter's `Authorization` header in constant
  time, verifies, **skips SETs it has already processed** (`jti` de-duplication with a lease and
  claim renewal, so a SET another instance is handling is left alone and one abandoned by a crash
  is taken over; the instance that took it over is the one that records and acknowledges it, a
  late instance whose handlers outlived the lease answers `503`), hands verified events to the
  handlers, answers `202`, `400` with an error document, `401`, `413`, `500` or `503`. The
  handlers run on the thread of the request, and an exception in one is a failed handler. The
  header is checked before the body is read; with several transmitters every one can have an
  **endpoint of its own** (`push.endpoints`), which knows its header without reading the SET.
- **Polls for SETs** (RFC 8936): short or long polling, acknowledgements and error reports ride on
  the next request and wait in a `PollAckStore` until it succeeded, invalid SETs are reported with
  their error code, `Retry-After` and `429` are honoured, the acknowledgements owed are flushed on
  shutdown, batch after batch. An answer that is not a poll response (no `sets` object, RFC 8936,
  section 2.3) fails the poll instead of passing for "no SETs", unless
  `poll.allow-empty-response` says otherwise.
- **Discovers the transmitter** from its `.well-known/ssf-configuration`, at the SSF location and
  at the one OpenID providers tend to use, and holds its issuer and endpoints to `https` unless a
  loopback address or `allow-insecure-http` says otherwise.
- **Manages its stream** (SSF 1.0, section 8.1): looks a stream up by id, or reuses, updates or
  creates the stream it wants, in the background with retries, learns the audience of the SETs
  and the poll endpoint from it, refuses every stream the transmitter returns with another issuer,
  validates **verification events** by stream and state, and deletes the stream on shutdown when
  asked. The management and poll endpoints are called with a fixed token or one obtained with the
  **client credentials grant**, renewed ahead of its expiry and after a `401`. The client
  authenticates with its secret, with a JWT it signs (`private_key_jwt`), with a JWT of its
  platform (a Kubernetes service account token, say) or with its TLS client certificate (RFC
  8705), see [Authenticating without a secret](#authenticating-without-a-secret).
- **Revokes access tokens and sessions**: `session-revoked` events fill a `TokenRevocationStore`;
  `EasySsf::Rack::RevocationMiddleware`, `EasySsf::Rack.revocation_guard` and
  `EasySsf.reject_if_revoked` reject tokens with that `sid` or that `sub` issued up to the event.
  A `SessionTerminator` ends server-side sessions as the event arrives;
  `EasySsf.subject_matches_within?` tells which sessions belong to the subject of an event, `scim`
  subjects included. Both act **only within the issuers the transmitter of the event is
  responsible for**, see [The issuers of a transmitter](#the-issuers-of-a-transmitter).
- **Keeps its state behind three store interfaces**, `JtiDedupStore`, `TokenRevocationStore` and
  `PollAckStore`: in memory by default, replaceable by implementations over the data store of the
  application, so that a SET pushed to one instance is handled once and acknowledged by whichever
  instance polls next.
- Records **metrics** through the `Metrics` interface under the Java names and reports its
  **health** per transmitter: metadata resolved, stream registered, last poll.

## Getting started

```ruby
# Gemfile
gem "easyssf-receiver", require: "easy_ssf/receiver"

group :test do
  gem "easyssf-test", require: "easy_ssf/testing"
end
```

The gems are named after the other easyssf libraries and their files after the `EasySsf` module
(`require "easy_ssf/receiver"`), so name the file where Bundler requires the gems for you
(`Bundler.require`, as Rails does).

The configuration keys are those of the Spring Boot starter and the .NET options, in kebab-case
(snake_case is accepted too, Symbols as well as Strings), under `easyssf.receiver`;
`EasySsf::ReceiverConfig.from_hash` reads them from any Hash, a parsed YAML or JSON file, with
durations as `"30s"` or `"24h"`. A key the receiver does not know is a configuration error that
names the key it resembles (a typo in `push.expected-auth-header` would otherwise leave the push
endpoint without the header it expects); `from_hash(..., strict: false)` ignores unknown keys, as
the Spring Boot, .NET and Go bindings do:

```yaml
# config.yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo   # required
    expected-audience: https://my-app.example             # or let the receiver register the stream
    push:
      expected-auth-header: Bearer s3cr3t                 # recommended
```

```ruby
require "yaml"
require "easy_ssf/receiver"
require "easy_ssf/rack"

settings = YAML.safe_load_file("config.yaml").dig("easyssf", "receiver")
config = EasySsf::ReceiverConfig.from_hash(settings)

credentials_changed = ->(context) { puts "credentials of #{context.subject.sub} changed" }
receiver = EasySsf::Receiver.new(config, handlers: [EasySsf.for_event("CaepCredentialChange", credentials_changed)])
# the configuration is validated, every failure at once (EasySsf::ConfigurationError)

receiver.start # registers the stream, starts polling; returns at once

push = EasySsf::Rack.push_app_for(receiver) # a Rack application for POST /ssf/push

# after the middleware that validated the access token and left its claims in the env
token_claims = lambda do |env|
  claims = env["myapp.jwt_claims"]
  claims && EasySsf::TokenClaims.new(issuer: claims["iss"], subject: claims["sub"],
                                     session_id: claims["sid"], issued_at: Time.at(claims["iat"]))
end
api = EasySsf::Rack::RevocationMiddleware.new(api, store: receiver.token_revocation_store, extract: token_claims)

health = receiver.health # healthy, degraded or unhealthy, per transmitter

receiver.close # stops (sends the acknowledgements it owes) and closes its own HTTP client
```

YAML has no placeholders: keep a secret out of the file by running it through ERB first, as Rails
does for its own configuration files (`expected-auth-header: "Bearer <%= ENV.fetch("SSF_PUSH_SECRET") %>"`):

```ruby
require "erb"
require "yaml"

settings = YAML.safe_load(ERB.new(File.read("config.yaml")).result).dig("easyssf", "receiver")
```

Nothing is started and no transmitter is called by `Receiver.new`; the push handler works at once.
`start` returns at once: the stream registration and the polling run on threads of the receiver.
`stop` ends the background work and leaves the receiver ready for another `start`; `close` stops
it and closes the `Faraday::Connection` it made for itself (a connection given as `http_client:`
is yours and stays as it is), after which it cannot start again (`EasySsf::ReceiverClosedError`).
`receiver.run { ... }` starts the receiver, yields it and closes it when the block returns or
raises; `EasySsf::Receiver.open(config, ...) { |receiver| ... }` builds it first. When a
transmitter fails to start, the ones started before it are stopped again and `start` can be tried
again.

The threads of the receiver do not survive `fork`. With a forking server (Puma in cluster mode,
Unicorn, Passenger) the receiver may be built before the fork, but it is started in the worker,
see [Rails](#rails).

To poll instead of being pushed to, and to let the receiver register its own stream:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo
    delivery-method: poll
    stream:
      management: receiver
      events-requested: [CaepSessionRevoked, CaepCredentialChange]
    poll:
      long-polling: true
    oauth2:
      token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
      client-id: my-app
      client-secret: "..."
```

The audience of the stream is learned from the registration, so `expected-audience` is not needed;
until the stream is registered, SETs are left for redelivery (`503`). See [Polling](#polling).

Every setting, with its default, is listed in [Configuration](#configuration) below and
documented on `EasySsf::ReceiverConfig` and its sections; the keys are those of the Java starter
and of the Go, .NET, Rust and Python ports.

### Calls to the transmitter

The HTTP client is a `Faraday::Connection`: `Receiver.new(config, http_client: connection)` uses
yours, with its adapter, proxy, TLS settings and middleware; without one the receiver makes a
connection with Faraday's default adapter and no middleware. Do not add a middleware that follows
redirects or raises on error statuses: the receiver follows redirects itself and reads responses
whatever their status.

```ruby
require "faraday"

connection = Faraday.new(ssl: { ca_file: "/etc/ssl/certs/internal-ca.pem" }) do |faraday|
  faraday.adapter Faraday.default_adapter
end
receiver = EasySsf::Receiver.new(config, http_client: connection)
```

The timeout of `easyssf.receiver.http.timeout` applies per call, so that a long poll can wait
longer. A response body larger than `easyssf.receiver.http.max-response-size` (4MB by default) is
not buffered: the call fails with `EasySsf::ResponseTooLargeError`, as if the transmitter were
unavailable, and is not tried again.

A management, metadata or JWK Set call that fails with a connection error or a `408`, `429`,
`500`, `502`, `503` or `504` is tried again, twice by default, after a quarter of a second
doubling up to five seconds or the `Retry-After` the transmitter sends
(`easyssf.receiver.http.retry.max-retries`, `initial-backoff`, `max-backoff`; `max-retries: 0`
turns it off). Poll requests are not retried: the poller has its interval and pauses on
`Retry-After`. The stream registrar keeps retrying a failed registration regardless.

A `401` from the stream management or poll endpoint makes the receiver drop its cached access
token and try once more, but only if it then has something else to send: a token obtained with the
client credentials grant is renewed, a configured `transmitter-access-token` is not sent a second
time to be refused again.

Every endpoint of a transmitter, configured or taken from its metadata or stream, must use
`https`, or `http` on loopback (`allow-insecure-http` lifts that, for development only); the poll
endpoint is checked before every request that carries the access token, also the one that flushes
the acknowledgements on shutdown. A redirect is followed only within the origin of the request,
the same scheme, host and port, and only to a scheme the policy allows: an `https` endpoint cannot
send the receiver's token to `http`, to another host or to another port.

Every call to a transmitter goes through an `EasySsf::Authorizer`: the bearer token of its
`TokenProvider`, and the headers of `easyssf.receiver.headers` (an API key, a tenant), which are
sent with every call including those for metadata and keys. For headers on particular endpoints
only, or anything else a transmitter wants, compose `StaticHeaders`, `EndpointHeaders` and your
own `AuthorizerFunc` with `Authorizers` and give the result to the `StreamClient` and `Poller` of
a transmitter in a customizer (see [Several transmitters](#several-transmitters)).

### Logging

The library logs to a stdlib `Logger`: `EasySsf.logger`, a `Logger` on `$stderr` at `WARN` until
replaced. Every component also takes a `logger:` of its own.

```ruby
require "logger"

EasySsf.logger = Logger.new($stdout, level: Logger::INFO) # or Rails.logger
receiver = EasySsf::Receiver.new(config, logger: Logger.new("log/ssf.log"))
```

Attributes follow the message as `key=value` pairs (`jti=... transmitter=...`). Secrets (the
client secret, access tokens, the expected `Authorization` header) and SETs are neither logged nor
shown by `inspect`.

### Configuration

Every setting of `easyssf.receiver`, with its default, as `EasySsf::ReceiverConfig.from_hash`
reads it (kebab-case as shown, snake_case is accepted too; durations as `"30s"`, `"1h30m"`,
`"250ms"` or a number of seconds; data sizes as `"4MB"`, `"512KB"` or a number of bytes, the
units binary multiples as in Spring's `DataSize`). The settings of a transmitter, from
`transmitter-issuer` to `push.delivery-endpoint-url`, repeat under `transmitters.<name>` for each
further transmitter; the one at the root is named `default`. Lists that are empty mean the default
given here. `ReceiverConfig#validate` reports every failure at once with its key
(`EasySsf::ConfigurationError#failures`); `Receiver.new` calls it. In code, the same settings are
keyword arguments and accessors in snake_case with durations in seconds:
`EasySsf::ReceiverConfig.new(transmitter_issuer: "...")`, `config.poll.interval = 30`.

| Setting | Default | |
|---|---|---|
| `enabled` | `true` | Switches the receiver off entirely when `false`: `Receiver.new` raises `EasySsf::ReceiverDisabledError`. |
| `transmitter-issuer` | | Issuer of the transmitter, must match `iss` of every SET. An `https` URL without query, fragment or user information; `http` only on loopback addresses or with `allow-insecure-http`. Required unless transmitters are configured by name. |
| `transmitter-metadata-url` | derived | By default `<host>/.well-known/ssf-configuration<issuer-path>` (SSF 1.0, section 7.2), falling back to `<issuer>/.well-known/ssf-configuration`. |
| `transmitter-jwks-url` | from metadata | Skips metadata discovery for the keys when set. |
| `allow-insecure-http` | `false` | Accepts `http` for the transmitter issuer and the endpoints it publishes on any host, with a warning on startup. For development only. |
| `expected-audience` | | Every SET must contain it in `aud`. Without it, the audience of the stream the receiver registers or looks up is used, and SETs that arrive before the stream is known are left for redelivery (503). Without either the configuration is invalid, unless `set-validation.allow-any-audience` is set. |
| `subject-issuers` | | Issuers the transmitter is responsible for besides its own: its events only take effect on the sessions and access tokens of users of these issuers. To set when the transmitter is not the identity provider that issues the tokens, see [The issuers of a transmitter](#the-issuers-of-a-transmitter). |
| `delivery-method` | `push` | `push` or `poll`. |
| `transmitter-access-token` | | Static access token for stream management and polling. |
| `headers.<name>` | | Headers sent with every call to the transmitter, metadata and keys included (an API key, a tenant). |
| `oauth2.token-uri` | | Token endpoint for the client credentials grant. |
| `oauth2.client-id` | | Required with `token-uri` unless `transmitter-access-token` is set; optional with `client-assertion`. |
| `oauth2.client-secret` | | No secret with `tls-client-auth`, `private-key-jwt` and `client-assertion`. |
| `oauth2.scopes` | | List of scopes to request. |
| `oauth2.client-authentication-method` | `client_secret_basic` | `client_secret_basic`, `client_secret_post`, `private-key-jwt`, `client-assertion` or `tls-client-auth`, see [Authenticating without a secret](#authenticating-without-a-secret). The names are accepted with `-` or `_`. |
| `oauth2.private-key-jwt.private-key` | | The RSA or EC private key the client assertion is signed with, PEM: its location (`file:/etc/ssf/receiver.key` or a plain path) or the PEM content. Required with `private-key-jwt`. |
| `oauth2.private-key-jwt.private-key-password` | | The password of the key, if it is encrypted. |
| `oauth2.private-key-jwt.key-id` | | The `kid` of the client assertion; none is sent when not set. |
| `oauth2.private-key-jwt.algorithm` | by the key | `RS256` for an RSA key (or `RS384`, `RS512`, `PS256`, `PS384`, `PS512`), `ES256`, `ES384` or `ES512` by the curve of an EC key. |
| `oauth2.private-key-jwt.certificate` | | The certificate of the private key, PEM: its location or the PEM content, for an authorization server that finds the key of the client by its certificate, Microsoft Entra ID for instance. The client assertion then names it in its `x5t#S256` header. A certificate that is not the one of the private key is refused. |
| `oauth2.private-key-jwt.audience` | the token endpoint | The `aud` of the client assertion, for an authorization server that expects its issuer there. |
| `oauth2.client-assertion.file` | | The file with the JWT of the platform, read for every token request; without it the `client_assertion_provider:` given to `Receiver.new` provides the JWT. |
| `oauth2.expiry-safety-window` | `30s` | How long before its expiry an access token is renewed, at most a quarter of its lifetime. |
| `oauth2.additional-parameters.<name>` | | Form parameters sent with the token request in addition to the grant. |
| `stream.management` | `none` | `receiver` makes the application create or update its stream on startup. |
| `stream.id` | | Stream created at the transmitter, looked up on startup. |
| `stream.events-requested` | | For a stream managed by the receiver; aliases or URIs, and the name of a family for all its event types (`caep`, `risc`, `scim`, or one of `event-families` that names event types). A name that is none of these fails the start. None are requested while empty. |
| `stream.description` | | For a stream managed by the receiver. |
| `stream.delete-on-shutdown` | `false` | For a stream managed by the receiver. |
| `poll.endpoint-url` | from the stream | |
| `poll.auto-startup` | `true` | Otherwise the application polls by calling `Poller#poll_now`. |
| `poll.interval` | `10s` | |
| `poll.initial-delay` | `0s` | |
| `poll.max-events` | `100` | SETs per request. |
| `poll.long-polling` | `false` | Keep one request outstanding that the transmitter holds until SETs are available, instead of polling every `interval`. |
| `poll.long-polling-hold` | `30s` | How long the transmitter holds a long poll request, agreed with it; the request waits that long plus a margin. |
| `poll.allow-empty-response` | `false` | Takes a poll response with an empty body or without `sets` for one without SETs, for a transmitter that answers that way against RFC 8936, section 2.3; such an answer fails the poll otherwise. |
| `poll.rate-limit.fallback-backoff` | `0s` | Pause after a `429` without `Retry-After`; `0s` means the next poll comes at the regular interval. |
| `poll.rate-limit.max-backoff` | `5m` | Longest pause a `Retry-After` header or the fallback can cause. |
| `set-validation.accepted-algorithms` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES384`, `ES512` | JWS algorithms accepted for SETs; asymmetric ones only (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`). `ES256`, on a 256-bit elliptic curve, is being deprecated for JOSE and accepted only when listed, with a warning. `EdDSA` is a configuration error in this port. |
| `set-validation.min-rsa-key-size` | `2048` | `0` disables the check; `3072` where the transmitter signs with such a key. |
| `set-validation.require-type-header` | `true` | Requires `typ: secevent+jwt`. |
| `set-validation.subject-compatibility` | `strict` | Requires the top-level `sub_id` claim of SSF 1.0. `legacy` accepts SETs of transmitters following earlier drafts, which put the subject into the event. |
| `set-validation.clock-skew` | `1m` | Tolerance for `iat` in the future. |
| `set-validation.allow-any-audience` | `false` | Accepts SETs with any `aud` when no audience is configured or known from a stream. For a transmitter that sends no `aud` only; with it the receiver also accepts SETs the transmitter issued for other receivers. |
| `set-validation.max-age` | `0s` | How long ago a SET may have been issued (`iat`) whose events `event-max-age` says nothing of; `0s` for any age. No clock skew is added. A transmitter delivers a SET again with the `iat` it had, so a limit has to be longer than the transmitter keeps trying. |
| `set-validation.event-max-age.<name>` | | How old a SET with an event may be: by event type (alias or URI), by what the URIs of some event types start with (a name that begins with a scheme and ends with `/` or `:`) or by event family (`caep`, `risc`, `scim`, `ssf` or one of `event-families`). An event type comes before a namespace, the longest first, that before its family, and that before `max-age`; of several events in a SET the shortest age holds. A name that is none of these fails the start. |
| `push.endpoint-path` | `/ssf/push` | Where the application mounts the push endpoint (`Receiver#push_endpoint_path`). Read at the root only, as it is one for the receiver. |
| `push.endpoints` | `shared` | `shared`: one endpoint for all transmitters; `per-transmitter`: one for each at the endpoint path followed by its name; `both`. See [A push endpoint per transmitter](#a-push-endpoint-per-transmitter). Read at the root only. |
| `push.expected-auth-header` | | Exact `Authorization` header value the transmitter must send. |
| `push.delivery-endpoint-url` | | How the transmitter reaches the push endpoint; required for a stream managed by the receiver with push delivery. |
| `transmitters.<name>` | | A further transmitter, with the settings from `transmitter-issuer` to `push.delivery-endpoint-url`. |
| `understood-subject-members` | `user`, `session`, `device`, `application`, `tenant`, `org_unit`, `group` | The members of a complex subject the application interprets; a SET with a member the transmitter declared critical that is not listed is rejected. |
| `event-aliases.<alias>` | | Aliases for event type URIs, e.g. `AcmeLogin: https://events.acme.example/login`, usable wherever an event type is named. Registered only after the whole configuration passed validation. |
| `event-families.<name>` | | Families of event types of the application or of a profile that is still a draft: the namespace its event type URIs begin with, as the value or as `namespace`, and optionally `event-types`, its event types by what follows the namespace, each of which gets an alias (`wise` with `workload-disabled` is `WiseWorkloadDisabled`). See [Event types of your own](#event-types-of-your-own). |
| `event-actions.<event type>` | `CaepSessionRevoked: terminate-session`, `CaepCredentialChange: logout-user` | What an event does, by alias or URI (an alias is found whatever its case is): `terminate-session`, `logout-user`, `require-authentication`, `log`, `ignore`, or the name of an action of the application. Entries add to the defaults. A key that is no event type fails the start. See [Event actions](#event-actions). |
| `http.timeout` | `5s` | Timeout per call to the transmitter; a long poll waits its hold time plus a margin regardless. |
| `http.user-agent` | | `User-Agent` header for calls to the transmitter; the one of Faraday when not set. |
| `http.max-response-size` | `4MB` | Largest response body accepted from the transmitter (metadata, JWK Set, token, stream configurations, poll responses); a larger one fails the call as if the transmitter were unavailable. |
| `http.retry.max-retries` | `2` | Retries of a management, metadata or JWK Set call that failed with a connection error or a `408`, `429`, `500`, `502`, `503` or `504`; `0` turns them off. Poll requests are never retried. |
| `http.retry.initial-backoff` | `250ms` | Pause before the first retry, doubling up to `max-backoff` or the `Retry-After` the transmitter sends. |
| `http.retry.max-backoff` | `5s` | |
| `dedup.enabled` | `true` | |
| `dedup.capacity` | `10000` | Size of the in-memory `jti` store. The oldest entry is evicted whatever its state, once `capacity` other SETs were added after it, so choose it well above the SETs received while a handler runs and while a transmitter may deliver a SET again: a SET that was evicted is handled again when it comes again. |
| `dedup.lease` | `1m` | How long a SET counts as being handled by the instance that claimed it without renewing the claim, which it does every third of this time while its handlers run. |
| `dedup.retention` | `168h` | How long a durable store remembers a processed SET. Validated, but not used by the in-memory store, which is bounded by `capacity`. |
| `revocation.enabled` | `true` | Record revocations and reject tokens of revoked sessions and users. |
| `revocation.session-event-types` | `CaepSessionRevoked` | Events that revoke the session they name, or the user if they name none. |
| `revocation.user-event-types` | | Events that revoke all tokens of the user they name issued up to the event, also when the subject names a session as well (a subject that only names a session revokes that); `CaepCredentialChange` or `RiscAccountDisabled` for instance. |
| `revocation.ttl` | `24h` | How long a revocation is remembered; at least the longest access token or cookie lifetime, or a revoked token is accepted again once the revocation is forgotten. |
| `session-termination.enabled` | `true` | End server-side sessions through the `session_terminator:` given to `Receiver.new`. |
| `session-termination.session-event-types` | | Deprecated, removed in 0.11.0: use `event-actions`. If set, it replaces the events mapped to `terminate-session`. |
| `session-termination.user-event-types` | | Deprecated, removed in 0.11.0: use `event-actions`. If set, it replaces the events mapped to `logout-user`. |
| `session-termination.scim-attribute-claims.<attribute>` | `externalId: sub`, `id: sub`, `userName: preferred_username` | Attributes of the `scim` subject of a SCIM Event and the claim of the logged-in user each is compared with. |
| `data.enabled` | `true` | The `data` settings are those of the database stores of the other ports. They are read and validated so that one configuration file serves every port; this port has no database stores yet and nothing uses them. |
| `data.initialize-schema` | `embedded` | `embedded`, `always` or `never`. |
| `data.table-prefix` | `EASYSSF_` | Letters, digits, `_` and `.` only. |
| `data.cleanup-interval` | `15m` | |
| `data.ack-retention` | `168h` | |
| `data.ack-delete-batch-size` | `100` | |

## Handlers

A handler is anything that responds to `call` (a Proc, a Method, an object) or an object with a
`handle(context)` method. It is given the `EasySsf::EventContext` of a verified SET. Every handler
is called for every SET, in order, after the built-in revocation and session termination handlers;
`EasySsf.for_event` filters by event type, alias or URI, and takes a handler or a block:

```ruby
class Audit
  def handle(context)
    context.event_types.each do |event_type|
      puts "#{EasySsf::EventTypes.alias_of(event_type)} #{context.idempotency_key} via #{context.delivery_method}"
    end
  end
end

step_up = EasySsf.for_event("CaepAssuranceLevelChange") do |context|
  payload = context.event("CaepAssuranceLevelChange") # the payload, a Hash with String keys
  subject = context.subject                           # the sub_id of the SET, resolved
  at = context.event_timestamp("CaepAssuranceLevelChange")
  puts "#{subject.sub} is at #{payload["current_level"]} since #{at}"
end

receiver = EasySsf::Receiver.new(config, handlers: [Audit.new, step_up])
```

A handler runs on the thread that delivered its SET: the thread of the request for push, the
thread of the poller for poll. Several SETs are handled at once, so a handler has to be safe
for concurrent use.

**Handlers must be idempotent.** A SET is handled at least once: when any handler raises, the push
endpoint answers `500` (a poller does not acknowledge the SET), the transmitter delivers the SET
again and every handler runs again. Key side effects outside the receiver's stores by
`context.idempotency_key`, the issuer and `jti` of the SET joined with `::` as in the other
easyssf libraries. The joined text is not a pair (the issuer `https://idp.example/a` with the
`jti` `b::c` reads like `https://idp.example/a::b` with `c`); where a receiver could have two such
transmitters, key by `context.identity`, the pair (`[issuer, jti]`, frozen), or by issuer and `jti`
in two columns.

A verified SET cannot be changed: the token, its claims and the payloads `context.event` returns
are frozen at any depth, so one handler cannot change what the next one sees. A handler that
wants to change a payload copies it first.

`context.event_token` is the `EasySsf::EventToken` itself: `jti`, `issuer`, `issued_at`,
`audience`, `txn`, `events` (payloads by event type URI) and the raw `claims`.

`context.events` gives the events of the SET, each as the type of its family:
`EasySsf::Caep::Event`, `Risc::Event`, `Scim::Event`, `EasySsf::StreamEvent` for the events about
the stream itself (verification, stream updated) and `EasySsf::GenericEvent` for an event type
the library has no model of. All of them are an `EasySsf::Event`: `event_type`, `alias_name` (`nil`
for a type without an alias), `payload` and `initiator` (the `initiating_entity` of CAEP, an
`EasySsf::InitiatingEntity`). `context.events(EasySsf::Caep::Event)` gives those of one class, and
`EasySsf.for_events` makes a handler that is called for each event of a class:

```ruby
on_caep = EasySsf.for_events(EasySsf::Caep::Event) do |event, context|
  puts "#{event.alias_name} by #{event.initiator} for #{context.subject_for(event.event_type).sub}"
end
```

A class the receiver makes no events of, one of the application for instance, is refused with an
`ArgumentError`: its handler would never be called.

### Typed handlers

`CaepHandler`, `RiscHandler` and `ScimHandler` have one method per kind of event. Subclass one,
override the methods the application acts on and wrap it with `EasySsf.caep_handler`,
`risc_handler` or `scim_handler`:

```ruby
class StepUp < EasySsf::CaepHandler
  def on_assurance_level_change(event, context)
    return unless event.change_direction == "decrease"

    puts "require a step-up for #{context.subject.sub} to #{event.current_level}"
  end
end

class Accounts < EasySsf::RiscHandler
  def on_account_disabled(event, context)
    puts "disable #{context.subject.email}: #{event.reason}"
  end
end

class Directory < EasySsf::ScimHandler
  def on_create(event, _context)
    puts "create #{event.subject.uri}: #{event.data.inspect}" if event.full?
  end

  def on_delete(event, _context)
    puts "delete #{event.subject.uri}"
  end
end

receiver = EasySsf::Receiver.new(
  config,
  handlers: [EasySsf.caep_handler(StepUp.new), EasySsf.risc_handler(Accounts.new), EasySsf.scim_handler(Directory.new)]
)
```

The event (`EasySsf::Caep::Event`, `Risc::Event`, `Scim::Event`) gives typed access to the
payload (`event.kind`, `event.event_timestamp`, `event.initiating_entity`, `event.reason_admin`,
`event.credential_type`, `event.payload` for everything else); a SCIM event carries the SCIM
resource it is about as `event.subject`. An event type in the CAEP or RISC namespace this version
does not know goes to `on_other_caep_event` or `on_other_risc_event`. A handler that also defines
`on_caep_event` (`on_risc_event`, `on_scim_event`) sees every event of its family through that
method instead and dispatches with `EasySsf.dispatch_caep_event(self, event, context)` when it
wants to. A class that cannot subclass the handler defines only the methods it acts on.

### Policies

A policy is what a receiver demands of a SET beyond what makes it a valid SET of its transmitter.
Policies are asked once the signature and the claims are verified, in order, and a SET one of them
refuses is answered like one that is not valid: it is not handled, not recorded as processed, and
a transmitter that pushes it gets the error code (RFC 8935, section 2.4; `EasySsf::ErrorCode` has
`ACCESS_DENIED` and `AUTHENTICATION_FAILED` as well).

`EasySsf::MaxAgePolicy` is the one for the age of a SET (`iat`). The receiver makes it of
`set-validation.max-age` and `set-validation.event-max-age`:

```yaml
set-validation:
  max-age: 24h                       # every event nothing else is said of
  event-max-age:
    caep: 1h                         # a family
    CaepSessionRevoked: 5m           # an event type, by alias or URI
    https://events.acme.example/: 2h # what the URIs of some event types start with
```

The limit of an event type comes before the one of a namespace, the longest first, that before
its family, and that before `max-age`; a SET with several events is held to the shortest. Nothing
is refused unless a limit is configured: RFC 8417 does not limit the age of a SET, and a
transmitter delivers one again, for hours or days, with the `iat` it had. No clock skew is added.
A key that is no event type, family or namespace fails the start, so that a limit is never one
for nothing; an alias is found whatever its case is, as an environment variable has it.

A policy of the application is an object with `check(token)` (`EasySsf::SetPolicy`) or anything
that responds to `call`, and raises an `EasySsf::RejectedError` to refuse a SET:

```ruby
no_credential_changes = lambda do |token|
  if token.events.key?(EasySsf::EventTypes::CAEP_CREDENTIAL_CHANGE)
    raise EasySsf::RejectedError.new(EasySsf::ErrorCode::ACCESS_DENIED, "No credential changes from this transmitter")
  end
end

receiver = EasySsf::Receiver.new(config, policies: [no_credential_changes])
```

The policies hold for the verifier every transmitter has in the end, also one a
`transmitter_customizers:` callable put in: a `JwtVerifier` is given each policy it does not have
yet (`JwtVerifier#add_policy`; two `MaxAgePolicy` with the same limits are equal), any other
verifier gets them around it (`EasySsf.with_policies`, a `PolicyVerifier`). No verifier loses a
policy by this. `EasySsf.apply_policies(verifier, policies)` does the same for a verifier built
by hand.

### Event types of your own

Vendor specific event types get an alias with `event-aliases`. A whole set of them, the events of
an application or of a profile that is still a draft, is a family: a name and the namespace its
event type URIs begin with. The library has `ssf`, `caep`, `risc` and `scim`
(`EasySsf::EventFamily::CAEP`); further ones are registered, which is how a draft such as the
Workload Identity Shared Events profile (OpenID WISE) is supported without a constant that would
be wrong once the draft changes:

```yaml
event-families:
  wise:
    namespace: https://schemas.openid.net/secevent/wise/event-type/
    event-types: [workload-disabled, credential-revoked]   # aliases WiseWorkloadDisabled, WiseCredentialRevoked
  acme: https://events.acme.example/                       # the namespace alone
```

```ruby
wise = EasySsf::EventFamily.register("wise", "https://schemas.openid.net/secevent/wise/event-type/")
wise.register_event_types("workload-disabled")   # the alias WiseWorkloadDisabled
EasySsf::EventTypes.family_of("WiseWorkloadDisabled") # => wise
```

- A name or a namespace another family has is refused, and a name is a family or an alias of an
  event type and never both, whatever its case. Of two namespaces of which one begins with the
  other, the longer one is the family of an event type.
- The name of a family is used where a setting names one (`set-validation.event-max-age.wise`)
  and stands for all its event types where the application lists several
  (`stream.events-requested: [wise, CaepSessionRevoked]`, `EasySsf::EventTypes.resolve_all`):
  `caep` is every CAEP event type the library has a constant for, a registered family the event
  types it named. What a transmitter sends is never read that way.
- Where the application lists event types, a name that is no event type, neither an absolute
  URI, an alias nor a family, is refused: a misspelled alias would otherwise be asked of the
  transmitter as an event type that is no URI.
- `EasySsf::EventTypes.resolve_name` finds the event type a configuration names: a URI, an alias,
  or an alias in another case if only one alias is written that way, and `nil` for anything else.
- Families and aliases are kept once per process (`EasySsf::Settings`, which `Receiver.new`
  applies after the whole configuration passed), so a transmitter in the same application has
  them as well.

An event the library has no model of is an `EasySsf::GenericEvent`, and
`EasySsf::GenericEvent.builder` builds one member by member, with a method for the members CAEP
1.0, section 2 defines for all its events and other profiles take over:

```ruby
event = EasySsf::GenericEvent.builder("WiseWorkloadDisabled")
                             .event_timestamp(Time.now)       # written in seconds
                             .initiating_entity(:policy)
                             .reason_admin("en", "Attestation failed")
                             .member("workload_id", "spiffe://example.org/billing")
                             .build
```

### Subjects

`context.subject` is an `EasySsf::Subject`, the top-level `sub_id` of the SET resolved: a simple
identifier (RFC 9493) or a complex subject whose members are identifiers.

```ruby
subject = EasySsf::Subject.from_claims(
  {
    "format" => "complex",
    "user" => { "format" => "iss_sub", "iss" => "https://idp.example/realms/demo", "sub" => "alice" },
    "session" => { "format" => "opaque", "id" => "session-1" },
    "tenant" => { "format" => "opaque", "id" => "acme" }
  }
)
subject.sub          # => "alice"
subject.issuer       # => "https://idp.example/realms/demo"
subject.session_id   # => "session-1"
subject.email        # => nil, the user is not identified by an email address
subject.complex?     # => true
subject.tenant.value # => "acme", an EasySsf::SubjectIdentifier
subject.member_names # => ["session", "tenant", "user"]
subject.raw          # the claim as received
```

`user_identifier` and `session` are the identifiers the receiver acts on; `user`, `session`,
`device`, `application`, `tenant`, `org_unit` and `group` are the members of a complex subject,
`member(name)` any other. A simple `opaque` identifier does not tell whether it names a user or a
session: it is `subject.opaque_id`, and the built-in handlers treat it as both. The `aliases`
format matches if any of its identifiers does, a `scim` identifier is read with
`EasySsf::Scim::ScimSubject.of(subject)` (`uri`, `resource_type`, `id`, `external_id`).

Two conventions are tolerated. Keycloak reports the revocation of all sessions of a user with a
session whose identifier is `ALL`; such a subject is resolved as one that names only the user.
Transmitters following earlier SSF drafts put the subject into the event instead of the top-level
`sub_id`; their SETs are rejected unless `set-validation.subject-compatibility` is `legacy`, and
`context.subject_for(event_type)` then returns the subject of the event.

`EasySsf::Subjects` builds identifiers, for tests and for `StreamClient#add_subject`:
`Subjects.iss_sub(issuer, sub)`, `email`, `opaque`, `phone_number`, `account`, `did`, `uri`,
`scim`, `aliases` and `complex_subject(user:, session:)`.

## Rack

`require "easy_ssf/rack"` adds `EasySsf::Rack`. It speaks the Rack protocol without
requiring the rack gem; the header names of its responses are lowercase, as Rack 3 requires.

| | |
|---|---|
| `EasySsf::Rack.push_app_for(receiver)` | The push endpoints as a Rack application, to be mounted at `receiver.push_endpoint_path`. `POST` with the SET as body; any other method is answered with `405`. By default one endpoint serves every configured transmitter; with `push.endpoints` every transmitter has one below it as well, see [A push endpoint per transmitter](#a-push-endpoint-per-transmitter). |
| `EasySsf::Rack.health_app(receiver)` | `GET` or `HEAD` answers the health as JSON: `200` while healthy or degraded, `503` when unhealthy. See [Metrics and health](#metrics-and-health). |
| `EasySsf::Rack::RevocationMiddleware` | Rejects requests whose access token was revoked, for everything behind it. See [Revoking access tokens](#revoking-access-tokens). |
| `EasySsf::Rack.revocation_guard(receiver) { \|env\| ... }` | The same check as a callable for single routes: `nil` for a request that may pass, the Rack response otherwise. |
| `EasySsf::Rack.start(receiver)` | `receiver.start`, and `receiver.close` in an `at_exit` hook of the process that called it. Returns the receiver. |
| `EasySsf::Rack.push_app(push_handler)` | A push endpoint for a `PushHandler` assembled by hand, or for the endpoint of one transmitter (`receiver.push_handler_for(name)`). |
| `EasySsf::Rack.push_endpoints_app(endpoints)` | Several push endpoints by the path of the request, `receiver.push_endpoints` for instance; any other path is answered with `404`. |

The transmitter authenticates with its `Authorization` header and the SET with its signature, so
the push route belongs outside the authentication of the application, and outside CSRF protection.

```ruby
# config.ru
require "yaml"
require "easy_ssf/rack"

config = EasySsf::ReceiverConfig.from_hash(YAML.safe_load_file("config.yaml").dig("easyssf", "receiver"))
receiver = EasySsf::Rack.start(EasySsf::Receiver.new(config, handlers: [->(context) { puts context.event_types }]))

# what your authentication left in the env for a request with a valid access token
token_claims = ->(env) { env["myapp.token_claims"] }

map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) } # POST /ssf/push
map("/health") { run EasySsf::Rack.health_app(receiver) }                     # GET /health
map("/api") do
  use Authentication # yours: validates the access token, sets env["myapp.token_claims"]
  use EasySsf::Rack::RevocationMiddleware, store: receiver.token_revocation_store, extract: token_claims
  run Api
end
```

`EasySsf::Rack.start` in a `config.ru` is right for a server that does not fork (Puma in single
mode, Falcon, WEBrick). The `at_exit` hook only acts in the process that called `start`. With a
forking server start the receiver in the worker, as shown for [Rails](#rails). A push receiver
that neither registers nor looks up its stream (no `stream.management`, no `stream.id`) has no
background work and needs no `start` at all.

### Rails

There is no Rails engine yet; three small files do what one would. The configuration, per
environment, with ERB for the secrets:

```yaml
# config/easyssf.yml
production:
  transmitter-issuer: https://idp.example/realms/demo
  transmitter-access-token: <%= ENV["SSF_TRANSMITTER_TOKEN"] %>
  stream:
    management: receiver
    events-requested: [CaepSessionRevoked, CaepCredentialChange]
  push:
    delivery-endpoint-url: https://my-app.example/ssf/push
    expected-auth-header: Bearer <%= ENV["SSF_PUSH_SECRET"] %>
```

An initializer builds the receiver. Building does not call the transmitter and starts no thread,
so it is safe in every process that loads the application (the console, a rake task, the Puma
master):

```ruby
# config/initializers/easyssf.rb
require "easy_ssf/rack"

EasySsf.logger = Rails.logger

config = EasySsf::ReceiverConfig.from_hash(Rails.application.config_for(:easyssf))
session_revoked = EasySsf.for_event("CaepSessionRevoked") do |context|
  Rails.logger.info("session #{context.subject.session_id} of #{context.subject.sub} was revoked")
end
Rails.application.config.x.ssf_receiver = EasySsf::Receiver.new(config, handlers: [session_revoked])
```

The routes mount the push endpoint and the health. A mounted Rack application is outside the
controllers, so neither their authentication nor CSRF protection applies to it:

```ruby
# config/routes.rb
Rails.application.routes.draw do
  receiver = Rails.application.config.x.ssf_receiver
  mount EasySsf::Rack.push_app_for(receiver), at: receiver.push_endpoint_path
  mount EasySsf::Rack.health_app(receiver), at: "/ssf/health"
end
```

The receiver is started in the process that serves requests. With Puma in cluster mode that is
the worker, after the fork, because threads do not survive it:

```ruby
# config/puma.rb
workers 2
preload_app!

before_worker_boot { Rails.application.config.x.ssf_receiver.start }    # on_worker_boot before Puma 7
before_worker_shutdown { Rails.application.config.x.ssf_receiver.stop } # on_worker_shutdown before Puma 7
```

Without workers (Puma in single mode, the default of a new Rails application) the worker hooks do
not run; start the receiver once the application is initialized instead. `after_initialize` also
runs in the console and in rake tasks, so guard it. `Rails::Server` is defined when the
application is started with `bin/rails server`; when Puma is started directly, use a condition of
your own, an environment variable for example:

```ruby
# config/initializers/easyssf.rb, continued: for a server that does not fork
Rails.application.config.after_initialize do
  EasySsf::Rack.start(Rails.application.config.x.ssf_receiver) if defined?(Rails::Server)
end
```

A receiver that polls, started in every worker, polls the same stream from every worker; see
[Sharing state between instances](#sharing-state-between-instances) before running more than one.

To reject the access tokens of revoked sessions in controllers, call the store where the token
was validated:

```ruby
class ApiController < ActionController::API
  before_action :reject_revoked_token

  private

  def reject_revoked_token
    store = Rails.application.config.x.ssf_receiver.token_revocation_store
    return unless EasySsf.reject_if_revoked(store, token_claims)

    response.set_header("WWW-Authenticate", EasySsf::REVOKED_WWW_AUTHENTICATE)
    head :unauthorized
  end

  # the claims of the access token your authentication validated, nil for a request without one
  def token_claims
    claims = request.env["myapp.jwt_claims"]
    claims && EasySsf::TokenClaims.new(issuer: claims["iss"], subject: claims["sub"],
                                       session_id: claims["sid"], issued_at: Time.at(claims["iat"]))
  end
end
```

### Sinatra

```ruby
require "sinatra/base"
require "easy_ssf/rack"

class Api < Sinatra::Base
  RECEIVER = EasySsf::Rack.start(EasySsf::Receiver.new(SSF_CONFIG))
  PUSH = EasySsf::Rack.push_app_for(RECEIVER)
  HEALTH = EasySsf::Rack.health_app(RECEIVER)
  REJECT_REVOKED = EasySsf::Rack.revocation_guard(RECEIVER) { |env| env["myapp.token_claims"] }

  post(RECEIVER.push_endpoint_path) { PUSH.call(env) }
  get("/health") { HEALTH.call(env) }

  before("/api/*") do
    rejected = REJECT_REVOKED.call(env)
    halt(*rejected) if rejected
  end

  get("/api/orders") { '["order-1"]' }
end
```

The guard is kept in a constant, not in a setting: Sinatra calls a Proc given to `set` when the
setting is read. Sinatra's default `protection` lets the push request through. Mounting the
applications in `config.ru` with `map`, as in [Rack](#rack), works as well.

### Any framework

`PushHandler#handle(authorization_header, body)` returns a `PushResponse` with a status and an
optional JSON body, for a framework that is not Rack or a transport that is not HTTP:

```ruby
refused = receiver.push_handler.authenticate(authorization_header)
# if refused: send refused.status and refused.body_bytes without reading the body of the request
response = refused || receiver.push_handler.handle(authorization_header, body)
status = response.status      # 202, 400, 401, 413, 500 or 503
document = response.body_bytes # the error document as JSON, nil without one
# send document as application/json with Content-Language: en
```

`authenticate` is optional, `handle` checks the header as well: called before the body is read, it
keeps a caller without the expected header from making the endpoint read up to 256 KiB.
`EasySsf::Rack::PushApp` does so.

`receiver.processor.process(encoded_set, :push)` is the step below: it verifies and handles a SET
received any other way and raises `RejectedError` (with the RFC 8935 `code`),
`TransmitterUnavailableError`, `InProgressError`, `HandlingError` or `StoreError`.

Assembling the parts by hand reads like the plain Java section of the Java README: a `JwtVerifier`
over a `JwkSetSource`, a `Processor` with a `JtiDedupStore` and handlers, a `PushHandler` over the
processor, a `StreamClient` with a `StreamRegistrar`, a `Poller`; see
`easyssf-receiver/test/test_processor.rb`, `test_stream.rb` and `test_poll.rb`.

## Polling

With `delivery-method: poll` the receiver fetches the SETs from the poll endpoint of its stream
(RFC 8936) on a thread of its own. A process that only polls needs no web server:

```ruby
config = EasySsf::ReceiverConfig.from_hash(YAML.safe_load_file("config.yaml").dig("easyssf", "receiver"))
receiver = EasySsf::Receiver.new(config, handlers: [->(context) { puts context.event_types }])
receiver.run do
  sleep # until the process is interrupted; the receiver is closed on the way out
end
```

- The poll endpoint is the one of the stream the receiver registers or looks up, or
  `poll.endpoint-url`.
- Short polling asks every `poll.interval`. With `poll.long-polling` one request stays outstanding
  and the transmitter holds it for up to `poll.long-polling-hold` until SETs are available.
- A SET is acknowledged with the next request once its handlers succeeded. A SET that fails
  verification is reported to the transmitter with its error code (`setErrs`). A SET whose handler
  raised is not acknowledged and comes again.
- The acknowledgements owed wait in the `PollAckStore`; `stop` and `close` send them, batch after
  batch, for five seconds at most.
- A response has to be a poll response: a JSON object with a `sets` object, empty if there are no
  SETs (RFC 8936, section 2.3). Anything else fails the poll and shows in the health; for a
  transmitter that answers a poll without SETs with an empty body or without `sets`, set
  `poll.allow-empty-response`.
- A `429` or a `Retry-After` header pauses the poller, for at most `poll.rate-limit.max-backoff`.
  A poller that stops does not send its pending acknowledgements while the transmitter asked it
  to wait; they stay pending.
- A poll goes on fetching a backlog (`moreAvailable`) only after a response of which at least one
  SET was acknowledged or reported, and a SET that could not be settled is handled once per poll:
  a handler that fails is not called a hundred times in a row.
- An acknowledgement or error report for a SET whose `jti` a store may not keep (empty, longer
  than 255 characters, with U+0000) is not given to the `PollAckStore`: the poller keeps it in
  memory until a request carried it, for at most 100 SETs and a `jti` of up to 8192 characters,
  under the key the store would keep it under, so that it is never sent to another transmitter or
  endpoint. These reports go first and count for a batch.
- A poll response with an escaped surrogate that has no pair (RFC 8259, section 8.2) is one the
  json gem refuses as a whole. The poller reads it once more with such escapes replaced, so that
  the other SETs are handled; a SET listed under a key that was changed that way is neither
  handled nor reported, as neither the key nor a report under it can be written, and comes again.
  The Java and Python libraries report it under the key it came with.

With `poll.auto-startup: false` the receiver does not poll by itself; the application calls
`poll_now`, from a scheduled job for example. It returns the number of SETs fetched and raises
`EasySsf::PollError` when the request failed:

```ruby
poller = receiver.transmitter("default").poller
fetched = poller.poll_now
```

## Stream management

| Configuration | What the receiver does on `start` |
|---|---|
| neither `stream.management` nor `stream.id` | Nothing: the stream is configured at the transmitter, the receiver is told its audience (`expected-audience`) and, for poll, its endpoint (`poll.endpoint-url`). |
| `stream.id` | Looks the stream up and learns its audience and poll endpoint from it. |
| `stream.management: receiver` | Reuses the stream it already has at the transmitter, brings it in line with the configuration (events requested, delivery, description), or creates it. Deletes it on `stop` with `stream.delete-on-shutdown`. |

The registration runs on a thread and is retried until the transmitter answers, so the application
starts without the transmitter. A stream the transmitter returns with another issuer than its own
is refused. Until the stream is known, SETs cannot be checked for their audience and are left for
redelivery.

A stream managed by the receiver with push delivery and a `push.expected-auth-header` is updated
at the transmitter on every start, unless the transmitter returns that very header in the stream
configuration: transmitters keep the header to themselves as a rule, and a header that was changed
since the stream was created would otherwise never reach the transmitter. Expect one `PATCH` of
the stream per start.

What a receiver asks of a stream is an `EasySsf::StreamRequest`; what the transmitter answers
with is an `EasySsf::StreamConfiguration`. `StreamRequest.push(url, authorization_header:,
events_requested:, description:)` and `StreamRequest.poll(...)` make the usual ones,
`StreamRequest.new(delivery:, events_requested:, description:, properties:)` any other, and a
member that is `nil` is one the request does not say, which an update leaves as it is. Members a
transmitter defines for itself go into `properties:` (or `request.with_property(name, value)`,
`StreamDelivery#with_property` for an option of the delivery): they are sent as they are and
compared when the registrar decides whether an existing stream satisfies the request
(`StreamConfiguration#satisfies?`), numbers as JSON numbers, so `10` is `10.0`. A property whose
value is `nil` is one that is not there. The delivery method names of the drafts before SSF 1.0
are recognised as push and poll (`StreamDelivery#push?`, `#poll?`, `#legacy_method?`).

`StreamConfiguration.push` and `StreamConfiguration.poll`, a `StreamConfiguration` given to
`StreamClient#create_stream`, `#replace_stream` or `StreamRegistrar.for_managed_stream`, and a Hash
given to `StreamClient#update_stream` still work as until 0.9.0, with a deprecation warning
(`ruby -W:deprecated`), and are removed in 0.11.0.

The `StreamClient` of a transmitter calls the management API directly: the status of the stream,
its subjects, a verification event. A status is text, so that one the specification does not
define can still be read; `status.state` is the `EasySsf::StreamState` (`ENABLED`, `PAUSED`,
`DISABLED`) or `nil`, and `status.enabled?`, `paused?` and `disabled?` ask for one.

```ruby
transmitter = receiver.transmitter("default")
stream_id = transmitter.stream.stream_id # nil until the stream is registered
client = transmitter.stream_client

client.status(stream_id).status # => "enabled"
client.update_status(stream_id, EasySsf::StreamStatusValue::PAUSED, reason: "maintenance")
client.update_status(stream_id, EasySsf::StreamStatusValue::ENABLED)

alice = EasySsf::Subjects.email("alice@example.com")
client.add_subject(stream_id, alice, verified: true)
client.remove_subject(stream_id, alice)

# asks for a verification event; the event that echoes the state is checked when it arrives
state = transmitter.verification.request_verification(client, stream_id)
```

`client.streams`, `stream(id)`, `create_stream`, `update_stream`, `replace_stream` and
`delete_stream` cover the configuration endpoint; a failed call raises `EasySsf::StreamError` with
the HTTP `status` and a message that names the endpoint by what it is for, not by its URL, and the
error code of the error document of the transmitter if it is one the library knows
(`EasySsf.known_error_code`). Neither the description nor the response body is quoted: they are
text of the transmitter, which may echo the `Authorization` header of the push endpoint. A verification event is validated before the handlers see it: it has to name
the stream of the receiver (`invalid_request` otherwise), and while the receiver waits for the
answer to a verification request, a state the event echoes has to be the one it sent
(`invalid_state` otherwise). An event with a state nobody asked for is accepted, as some
transmitters add one to the verification events they initiate;
`transmitter.verification.reject_unrequested_state = true` rejects it. The answer to a verification
request is waited for five minutes (`transmitter.verification.pending_state_lifetime`, in
seconds) and for at most 100 requests at a time: with several instances the answer may be pushed
to another one than the instance that asked, which must not reject the events that follow for
good. A state that was answered is accepted again for that time, as the SET that answered it is
delivered again when a handler failed on it. Handle a verification event like any other, with
`EasySsf.for_event("SsfStreamVerification")`.

## Authenticating without a secret

`easyssf.receiver.oauth2.client-authentication-method` says how the receiver authenticates at the
token endpoint: `client_secret_basic` (the default) or `client_secret_post` with
`oauth2.client-secret`, or without a secret:

```yaml
oauth2:
  token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
  client-id: my-app
  client-authentication-method: private-key-jwt   # RFC 7523
  private-key-jwt:
    private-key: file:/etc/ssf/receiver.key        # RSA or EC, PEM; a path or the PEM content
    # private-key-password: "..."                  # if the key is encrypted
    key-id: receiver-key                           # optional kid
    # algorithm: PS256                             # default RS256, or ES256/ES384/ES512 by the curve
    # audience: https://idp.example/realms/demo    # default the token endpoint
```

- **`private-key-jwt`** (`private_key_jwt`, OpenID Connect Core 1.0, section 9; RFC 7523): every
  token request carries a new JWT signed with the key of the receiver, valid for a minute. A key
  of the curve P-256 is used with a warning, as `ES256` is being deprecated. In code:
  `EasySsf::ClientCredentialsTokenProvider.with_private_key_jwt`, with `EasySsf.load_private_key`
  for the key (an `OpenSSL::PKey`).
  The JWT has the `typ` header `JWT` and the claim `nbf`, the time it was issued at. With
  `private-key-jwt.certificate` (`certificate:` in code, `EasySsf.load_certificate`) it names the
  certificate of the key in its `x5t#S256` header (RFC 7515, section 4.1.8), for an authorization
  server that finds the key of the client by its certificate: Microsoft Entra ID looks for the
  thumbprint and not for a `kid`, and documents `PS256` for its certificate credentials. Not yet
  tried against an Entra tenant.
- **`client-assertion`**: a JWT the platform issues for the workload, such as the projected
  service account token of a Kubernetes pod, read from `oauth2.client-assertion.file` with every
  token request, or provided by the `client_assertion_provider:` given to `Receiver.new`, a
  `ClientAssertionProvider` or anything that responds to `call`. `client-id` is optional. In code:
  `ClientCredentialsTokenProvider.with_client_assertion` with a `FileClientAssertionProvider`.
- **`tls-client-auth`** (`tls_client_auth` and `self_signed_tls_client_auth`, RFC 8705): the
  client certificate authenticates, the token request names the client with `client_id`. The
  certificate is the one of the `Faraday::Connection` given as `http_client:`; there is no setting
  for it, as Ruby has no counterpart of Spring's SSL bundles. The same connection calls the
  transmitter, so certificate-bound access tokens (RFC 8705, section 3) work at the stream
  management and poll endpoints. In code:
  `ClientCredentialsTokenProvider.with_tls_client_authentication`.

```ruby
http_client = Faraday.new(
  ssl: { client_cert: OpenSSL::X509::Certificate.new(File.read("/etc/ssf/receiver.crt")),
         client_key: OpenSSL::PKey.read(File.read("/etc/ssf/receiver.key")) }
)
receiver = EasySsf::Receiver.new(config, http_client: http_client) # client-authentication-method: tls-client-auth
```

## Revoking access tokens

A resource server validates access tokens locally and does not notice when the session behind one
ends. With `revocation.enabled` (the default) the receiver records what `session-revoked` events
revoke in its `TokenRevocationStore`: the session an event names (the `sid` of the tokens), or,
if it names only a user, every token of that user (`sub`) issued up to the time of the event.
`revocation.user-event-types` lists events that always revoke the user. Tokens are revoked at the
issuer the subject names, else at the transmitter, and only at an issuer
[the transmitter is responsible for](#the-issuers-of-a-transmitter). A revocation is remembered
for `revocation.ttl`, which has to cover the longest access token lifetime.

The check comes after your authentication, which validated the token and knows its claims:

```ruby
# for everything behind it: 401 with WWW-Authenticate for a revoked token, 503 when the store fails
use EasySsf::Rack::RevocationMiddleware, store: receiver.token_revocation_store do |env|
  claims = env["myapp.jwt_claims"]
  claims && EasySsf::TokenClaims.new(issuer: claims["iss"], subject: claims["sub"],
                                     session_id: claims["sid"], issued_at: Time.at(claims["iat"]))
end
```

```ruby
# for single routes: nil, or the Rack response to answer with
reject_revoked = EasySsf::Rack.revocation_guard(receiver) { |env| env["myapp.token_claims"] }
rejected = reject_revoked.call(env)

# anywhere else
revoked = EasySsf.reject_if_revoked(receiver.token_revocation_store, token_claims)
```

A revoked token is answered with `401` and `WWW-Authenticate: Bearer error="invalid_token",
error_description="The token was revoked"` (`EasySsf::REVOKED_WWW_AUTHENTICATE`), a failing store
with `503`: a store that cannot answer must not let a revoked token through. A request without a
token (the extractor returns `nil`) passes; whether anonymous requests are allowed is for the
application to decide. Neither the middleware nor the guard validates tokens: an extractor that
reads claims from the `Authorization` header has to verify the token first.

Sessions and subjects are scoped to the issuer of their tokens. An event names it in an `iss_sub`
identifier; for identifiers without one, the transmitter that sent the event is taken to be the
issuer.

## Ending sessions

An application whose sessions are not access tokens (an OIDC client with a session cookie) gives
the receiver a `session_terminator:` over its session store: an object with
`terminate_sessions(subject, issuers)` or anything that responds to `call` with the two, returning
the number of sessions ended. `EasySsf.subject_matches_within?` compares the subject of an event
with the claims of the ID token a user logged in with, among the sessions of users of the issuers
the transmitter of the event is responsible for:

```ruby
terminate_sessions = lambda do |subject, issuers|
  ended = sessions.select do |_id, session|
    EasySsf.subject_matches_within?(subject, session.id_token_claims, name: session.username, issuers: issuers)
  end
  ended.each_key { |id| sessions.delete(id) }
  ended.size
end

receiver = EasySsf::Receiver.new(config, session_terminator: terminate_sessions)
```

The `issuers` are those of [the transmitter of the event](#the-issuers-of-a-transmitter). An event
whose subject names another issuer does not reach the terminator; for the subjects that name none
(an email address, a session or opaque identifier, a `scim` resource)
`EasySsf.subject_matches_within?` only matches claims whose `iss` is one of them, so a session of
a login that does not tell its issuer is not ended. Pass them on: with `EasySsf.subject_matches?`,
which matches whatever the issuer, a transmitter ends the sessions of the users of another
identity provider. A terminator that takes the subject only, as before 0.9.0, is refused with an
`ArgumentError` when the receiver is built.

[`event-actions`](#event-actions) says which events end which sessions (`CaepSessionRevoked`
ends the session named, or all sessions of the user if it names none; `CaepCredentialChange` the
session it names, if any, and all sessions of the user), and
`easyssf.receiver.session-termination` how a `scim` subject is matched (`externalId` and `id` with `sub`,
`userName` with `preferred_username` by default; `EasySsf.subject_matches_with?` takes other
pairs). A session is matched by its `sid` and, if the event names an issuer, by `iss` as well; a
user by `iss` and `sub`, by `email` ignoring case, or by the claim named like the format
(`phone_number`). The terminator runs on the thread that handles the SET and has to be safe
for concurrent use; one that raises leaves the SET for redelivery.

### Event actions

`easyssf.receiver.event-actions` maps an event type to what it does:

```yaml
event-actions:
  CaepSessionRevoked: terminate-session        # the default
  CaepCredentialChange: logout-user            # the default
  CaepAssuranceLevelChange: require-authentication
  RiscAccountDisabled: logout-user
  CaepRiskLevelChange: log
  CaepDeviceComplianceChange: quarantine       # an action of the application
  CaepTokenClaimsChange: ignore
```

| Action | What it does |
|---|---|
| `terminate-session` | Ends the session the event names, or all sessions of its user if it names none. |
| `logout-user` | Ends the session the event names, if any, by itself, and then all sessions of its user. The session terminator is called twice for such an event: the session is ended whether or not the user of the event is found in it, and it is all there is to end for an event that names no user. |
| `require-authentication` | Takes the login out of the session and keeps the session, where the terminator responds to `require_authentication(subject, issuers)` (`EasySsf::SessionReauthenticator`); a terminator that cannot ends the session instead, so that nobody stays logged in who should not. |
| `log` | Logs the event with its subject and does nothing else (`EasySsf::LoggingEventAction`), to see what a transmitter sends before acting on it. |
| `ignore` | Nothing, which takes a default away. |
| any other name | The action of that name given to the receiver: an object with `name` and `apply(event, context)` (`EasySsf::EventAction`), `Receiver.new(config, event_actions: [Quarantine.new])`. One with the name of an action above replaces it. |

The three actions for sessions need a `session_terminator:`; where there is none they are not
applied, and the receiver warns about such an entry at the start unless it is one of the two
defaults. `log`, `ignore` and the actions of the application apply in any application, a resource
server as well. Other handlers see the event whatever it is mapped to: the revocation of access
tokens goes by `revocation.*`. A key that is no event type and an action nobody has fail the
start. Like a handler, an action is idempotent, and one that raises has the SET delivered again.

The lists `session-termination.session-event-types` and `user-event-types` are deprecated and
removed in 0.11.0: a list that is set replaces the events mapped to its action. An event type of
both lists keeps logging the user out.

## Sharing state between instances

A SET is pushed to one instance of an application. The receiver keeps the processed SETs, the
revocations and the acknowledgements a poller owes in the `JtiDedupStore`, `TokenRevocationStore`
and `PollAckStore` it is given (`dedup_store:`, `revocation_store:`, `poll_ack_store:`), in memory
by default (`InMemoryJtiDedupStore`, `InMemoryTokenRevocationStore`, `InMemoryPollAckStore`). This
port ships no database stores yet; implement the three interfaces over your own data access
(ActiveRecord, Sequel, Redis). Each is a module that documents the methods and their contract;
including it is optional, the receiver only calls the methods:

```ruby
# Revocations in Redis, shared by every instance. The store is called from several threads.
class RedisRevocationStore
  include EasySsf::TokenRevocationStore

  def initialize(redis, ttl:)
    @redis = redis
    @ttl = ttl
  end

  def revoke_session(issuer, session_id)
    @redis.set(key("sid", issuer, session_id), "1", ex: @ttl)
  end

  def session_revoked?(issuer, session_id)
    !@redis.get(key("sid", issuer, session_id)).nil?
  end

  # a production store keeps the most recent time atomically (a Lua script, or WATCH)
  def revoke_subject(issuer, subject, revoked_at)
    current = subject_revoked_at(issuer, subject)
    revoked_at = current if current && current > revoked_at
    @redis.set(key("sub", issuer, subject), revoked_at.to_f.to_s, ex: @ttl)
  end

  def subject_revoked_at(issuer, subject)
    value = @redis.get(key("sub", issuer, subject))
    value && Time.at(value.to_f).utc
  end

  private

  def key(kind, issuer, id)
    "ssf:revoked:#{kind}:#{issuer}:#{id}"
  end
end

store = RedisRevocationStore.new(redis, ttl: config.revocation.ttl)
receiver = EasySsf::Receiver.new(config, revocation_store: store)
```

| Interface | Methods |
|---|---|
| `EasySsf::JtiDedupStore` | `claim(token)` returns a `JtiClaim` (granted, in progress or processed), atomically; `processed(token, claim)`, `forget(token, claim)` and `renew(token, claim)` act only on the claim they are given, so that an instance whose handlers outlived the lease does not complete the claim of the instance that took the SET over. |
| `EasySsf::TokenRevocationStore` | `revoke_session(issuer, session_id)`, `revoke_subject(issuer, subject, revoked_at)`, `session_revoked?(issuer, session_id)`, `subject_revoked_at(issuer, subject)`. |
| `EasySsf::PollAckStore` | `record(issuer, ack)`, `pending(issuer, limit)`, `remove(issuer, jtis)`, `size(issuer)`; the entries are `EasySsf::PendingAck`. |

Several Puma workers (or Unicorn or Passenger processes) are several instances: each process has
its own receiver threads, and the in-memory stores are not shared between them. What that means,
per feature:

- **Push.** The transmitter's request reaches one worker, which verifies and handles the SET. A
  redelivery may reach another worker, whose in-memory `JtiDedupStore` does not know the `jti`:
  the handlers run again. That is why handlers must be idempotent; a shared store makes the
  second delivery a no-op.
- **Revocation.** A `TokenRevocationStore` in memory revokes tokens only on the worker that
  received the SET; the other workers keep accepting them. Share the store, or run one worker,
  when revocation matters.
- **Stream registration.** Every worker that is started runs a `StreamRegistrar`. With
  `stream.management: receiver` each looks the stream up and finds the one the first worker
  registered, so one stream results; `delete-on-shutdown` then deletes it when the first worker
  stops. Prefer a stream created at the transmitter (`stream.id`) with several workers, or let one
  process own the stream.
- **Polling.** Every worker polls the same stream. The transmitter hands a SET to one poll
  request, so each SET is handled once, but the acknowledgements and the de-duplication of
  redeliveries live in the worker that polled. With in-memory stores, run the poller in one
  process (a separate process that only polls, see [Polling](#polling)) or share the
  `PollAckStore` and `JtiDedupStore`.

Threads of one process share one receiver and its stores; several threads per worker need
nothing. Two layouts avoid all of this: one process per host behind a load balancer with shared
stores, or a single process that polls next to the web workers that serve the push endpoint.

## Several transmitters

Further transmitters go under `easyssf.receiver.transmitters.<name>`, each with the settings of a
transmitter; the one at `easyssf.receiver` is named `default` and may be left out. The issuer of a
SET selects the transmitter that verifies it, and the one push endpoint authenticates each
transmitter by its own header (or every transmitter gets
[an endpoint of its own](#a-push-endpoint-per-transmitter)). Each transmitter speaks for its own
issuer only, see [The issuers of a transmitter](#the-issuers-of-a-transmitter):

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo
    expected-audience: https://my-app.example
    push:
      expected-auth-header: Bearer s3cr3t
    transmitters:
      partner:
        transmitter-issuer: https://partner.example/realms/demo
        delivery-method: poll
        transmitter-access-token: partner-token
        stream:
          id: stream-of-my-app
```

```ruby
receiver = EasySsf::Receiver.new(config, handlers: [->(context) { puts context.event_token.issuer }])
receiver.transmitters.map(&:name)                                           # => ["default", "partner"]
receiver.transmitter("partner").issuer                                      # => "https://partner.example/realms/demo"
receiver.transmitter_by_issuer("https://idp.example/realms/demo").name      # => "default"
```

An `EasySsf::Transmitter` holds what the receiver built for it: `config`, `metadata`, `keys`,
`verifier`, `tokens`, `authorizer`, `stream_client`, `stream`, `verification`, `registrar`,
`poller`. `transmitter_customizers:` replace parts of any transmitter before the receiver is
assembled; each is called with every transmitter, `transmitter.name` tells which:

```ruby
pin_keys = lambda do |transmitter|
  next unless transmitter.name == "partner"

  # verify the SETs of this transmitter with keys from a file instead of its jwks_uri
  transmitter.keys = EasySsf::StaticJwkSet.new(JSON.parse(File.read("partner-jwks.json")))
  transmitter.verifier = EasySsf::JwtVerifier.new(
    transmitter.issuer, transmitter.keys, EasySsf::VerifierOptions.new(expected_audiences: ["https://my-app.example"])
  )
end

receiver = EasySsf::Receiver.new(config, transmitter_customizers: [pin_keys])
```

### A push endpoint per transmitter

The shared endpoint of a receiver with several transmitters has to read the SET before it knows
whose `Authorization` header to expect. `easyssf.receiver.push.endpoints: per-transmitter` gives
every transmitter that delivers by push an endpoint at the endpoint path followed by its name,
`/ssf/push/default` and `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`,
the default, changes nothing. `receiver.push_endpoints` are the endpoints the setting asks for, by
their path, and `EasySsf::Rack.push_app_for(receiver)` serves them:

```ruby
# config.ru: POST /ssf/push and /ssf/push/<name>, 404 otherwise
map(receiver.push_endpoint_path) { run EasySsf::Rack.push_app_for(receiver) }
```

The endpoint of a transmitter checks the `expected-auth-header` of that transmitter before it
reads the body and rejects a valid SET of another transmitter of the receiver with
`invalid_issuer`; a name that is not the one of a transmitter that pushes is answered with `404`.
`receiver.push_handler_for(name)` is the endpoint of one transmitter, to mount it elsewhere with
`EasySsf::Rack.push_app`, `EasySsf::Rack.push_endpoints_app(receiver.push_endpoints)` serves a
Hash of endpoints by path, and `PushHandler#authenticate_for` and `#handle_for` are what a
framework adapter calls.

### The issuers of a transmitter

A transmitter is responsible for its own issuer, the `iss` of its SETs: the two ready-made
handlers only act on the sessions and tokens of that issuer, ignore an event whose subject names
another, with a warning, and hand the issuers to the `SessionTerminator` for the subjects that
name none (an email address, a session identifier). The signature of a SET proves who sent it,
not that the sender is responsible for the subject, which matters as soon as a receiver has more
than one transmitter, the identity providers of the tenants of an application for instance. If a
transmitter is not the issuer of the tokens and sessions, an SSF service next to the identity
provider say, tell the receiver which issuers it is responsible for besides its own:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://ssf.example
    subject-issuers: [https://idp.example/realms/demo]
```

Without that, its events are ignored. Your own handlers find the issuers in
`context.subject_issuers` and ask `context.subject_issuer?(issuer)`; a receiver assembled by hand
sets `ProcessorOptions#subject_issuers`.

## Metrics and health

`metrics:` takes an implementation of `EasySsf::Metrics`, called under the names of the Java
library; subclass `NoopMetrics` and record what you need over your meter (OpenTelemetry,
Prometheus, StatsD). The methods are called from several threads and must not block.

```ruby
class CountingMetrics < EasySsf::NoopMetrics
  attr_reader :sets

  def initialize
    super
    @lock = Mutex.new
    @sets = Hash.new(0)
  end

  # easyssf.receiver.sets: outcome is one of EasySsf::SetOutcome ("handled", "duplicate", "invalid", ...)
  def set_received(transmitter, delivery, outcome)
    @lock.synchronize { @sets[[transmitter, delivery.to_s, outcome]] += 1 }
  end
end

receiver = EasySsf::Receiver.new(config, metrics: CountingMetrics.new)
```

| Method | Metric |
|---|---|
| `set_received(transmitter, delivery, outcome)` | `easyssf.receiver.sets`, a counter of received SETs. The outcomes: `handled`, `duplicate`, `in-progress`, `invalid`, `unavailable`, `failed`, `unauthenticated`. |
| `event_handled(transmitter, event_type, delivery)` | `easyssf.receiver.events`, a counter of handled events. |
| `poll_completed(transmitter, duration, success)` | `easyssf.receiver.poll`, the duration of poll requests in seconds. |
| `pending_acks_changed(transmitter, pending_acks)` | `easyssf.receiver.poll.pending-acks`, a gauge of the acknowledgements a poller owes. |

`transmitter` is the issuer; `receiver.name_of(issuer)` gives the configured name for a label. For
a SET that was rejected it is the issuer only if that is a transmitter of the receiver, and `nil`
otherwise: the `iss` of such a SET is not verified, and whoever reaches the push endpoint could
make up a new one with every request. A `Verifier` of your own that wraps a `JwtVerifier` should
pass `knows_issuer?` on, or every rejected SET counts for no transmitter.

`receiver.health` reports what the receiver knows without calling a transmitter:

```ruby
health = receiver.health
health.status.to_s  # "healthy", "degraded" or "unhealthy": the worst of the transmitters
health.description
health.transmitters.each do |transmitter|
  puts "#{transmitter.name}: #{transmitter.status} #{transmitter.stream_registration} #{transmitter.poll_error}"
end
JSON.generate(health.to_mapping) # what EasySsf::Rack.health_app answers
```

A transmitter is `healthy` once it was reached (its metadata was retrieved, its stream, if looked
up or managed, is registered, and for poll the last poll succeeded), `degraded` while there was no
contact yet (the application starts without the transmitter), and `unhealthy` when the last poll
failed or the stream registration failed. `EasySsf::Rack.health_app` answers `503` only for
`unhealthy`.

## Testing your receiver

`EasySsf::Testing::TestTransmitter` (gem `easyssf-test`, `require "easy_ssf/testing"`) signs SETs,
serves its metadata and JWK Set, hands out access tokens and emulates the stream management and
poll endpoints, all in-process through the `Faraday::Connection` it hands out: give it to the
receiver as its HTTP client, no socket is involved and the connection refuses every other host.

```ruby
require "minitest/autorun"
require "rack/mock_request"
require "easy_ssf/rack"
require "easy_ssf/testing"

class SessionRevokedTest < Minitest::Test
  include EasySsf::Testing::Waiting # eventually, during

  def test_a_pushed_session_revoked_event_revokes_the_session
    transmitter = EasySsf::Testing::TestTransmitter.new
    config = EasySsf::ReceiverConfig.new(transmitter_issuer: transmitter.issuer,
                                         expected_audience: EasySsf::Testing::AUDIENCE)
    receiver = EasySsf::Receiver.new(config, http_client: transmitter.client)
    subject = EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(transmitter.issuer, "alice"),
                                                session: EasySsf::Subjects.opaque("session-1"))
    encoded_set = transmitter.set("CaepSessionRevoked", subject)

    response = Rack::MockRequest.new(EasySsf::Rack.push_app_for(receiver)).post("/ssf/push", input: encoded_set)

    assert_equal 202, response.status
    assert receiver.token_revocation_store.session_revoked?(transmitter.issuer, "session-1")
  end

  def test_a_polled_set_is_handled_and_acknowledged
    transmitter = EasySsf::Testing::TestTransmitter.new
    config = EasySsf::ReceiverConfig.from_hash(
      {
        "transmitter-issuer" => transmitter.issuer, "expected-audience" => EasySsf::Testing::AUDIENCE,
        "delivery-method" => "poll", "transmitter-access-token" => EasySsf::Testing::ACCESS_TOKEN,
        "poll" => { "endpoint-url" => transmitter.poll_url, "interval" => "50ms" }
      }
    )
    handled = Queue.new
    receiver = EasySsf::Receiver.new(config, handlers: [->(context) { handled << context.event_types }],
                                             http_client: transmitter.client)
    receiver.run do
      transmitter.queue_set(transmitter.set("CaepCredentialChange", EasySsf::Subjects.email("alice@example.com")))

      assert_equal [EasySsf::EventTypes::CAEP_CREDENTIAL_CHANGE], handled.pop
      eventually(what: "the acknowledgement") { transmitter.acknowledged_sets.size == 1 }
    end
  end
end
```

`transmitter.set(event_type, subject)` is a valid signed SET addressed to
`EasySsf::Testing::AUDIENCE`; `set_claims` returns its claims to change before `sign_set(claims)`.
`transmitter.set_available(false)` simulates an outage, `transmitter.expire_access_tokens` a
rejected token, `transmitter.set_long_poll_hold(seconds)` a transmitter that holds long polls,
`transmitter.access_token_for(sub, sid, issued_at)` is an access token of the identity provider.
`transmitter.streams`, `acknowledged_sets`, `reported_errors`, `poll_requests` and
`verification_requests` tell what the receiver did. `EasySsf::Testing.client_for(a, b)` routes to
several transmitters (give each its own `host:`), and its block intercepts requests to answer or
fail them. `EasySsf::Testing.generate_key(1024, "weak")` makes keys a receiver has to reject,
`sign` and `sign_with` sign claims with any key and algorithm, `unsigned` makes an `alg: none`
token. `transmitter.publish_jwks` publishes keys of any type, for a transmitter that does not sign
with RSA, and `transmitter.push_authorization_header(stream_id)` returns the `Authorization`
header the receiver set for a stream, which the stream configurations the transmitter returns do
not contain. `EasySsf::Testing::ManualClock` is a `clock:` that a test moves by hand
(`Receiver.new(config, clock: clock)`). `transmitter.rack` is the transmitter as a Rack
application, for a test that wants a real port.

The client authenticates with `CLIENT_SECRET` by default. For a receiver that authenticates
without a secret, `transmitter.require_private_key_jwt(public_key)` makes the token endpoint
verify a signed assertion (`private_key_jwt`), and
`transmitter.require_client_assertion(issuer, subject, issuer_key)` one that a platform issued,
such as a Kubernetes service account token, which `transmitter.sign_client_assertion` makes.
Mutual TLS needs a handshake, which the in-process client does not have: serve the transmitter
over TLS on a loopback port and name the certificate of the client:

```ruby
transmitter = EasySsf::Testing::TestTransmitter.new
client_identity = EasySsf::Testing.new_tls_identity("receiver")
transmitter.require_client_certificate(client_identity)
server_identity = EasySsf::Testing.new_tls_identity("transmitter", transmitter.host)
transmitter.start_tls(server_identity, client_identity) do |server|
  receiver = EasySsf::Receiver.new(config, http_client: server.client(client_identity)) # presents the certificate
  # ...
end # the server is closed
```

The transmitter keeps its issuer, issues its token to that certificate only and accepts the token
at the stream management and poll endpoints only with it (RFC 8705, sections 2 and 3).
`transmitter.client_authentication_failures` tells why a client was refused. These are the only
tests that open a socket.

A SET of your own is built with `EasySsf.new_set` and signed with `EasySsf::Signing`
(`require "easy_ssf/signing"`), which the test transmitter uses too (`transmitter.signer`):

```ruby
require "openssl"
require "easy_ssf/signing"

issuer = "https://idp.example/realms/demo"
subject = EasySsf::Subjects.complex_subject(user: EasySsf::Subjects.iss_sub(issuer, "alice"),
                                            session: EasySsf::Subjects.opaque("session-1"))
claims = EasySsf.new_set(issuer)
                .audience("https://my-app.example")
                .subject(subject)
                .event("CaepSessionRevoked",
                       EasySsf::Caep.new_payload.event_timestamp(Time.now).initiating_entity("admin").build)
                .claims

private_key = OpenSSL::PKey::RSA.generate(2048) # or an OpenSSL::PKey::EC on P-256, P-384 or P-521
signer = EasySsf::Signing::Signer.new(private_key, key_id: "key-1", algorithm: "RS256")
encoded_set = signer.sign(claims)               # typ secevent+jwt, kid key-1
jwks = EasySsf::Signing.jwk_set(signer)         # the JWK Set to publish at the jwks_uri
```

`transmitter.sign_set` takes the claims as a Hash or as JSON text, which is signed as it is, for
a SET no JSON writer produces (an escaped surrogate without its pair, a member twice).
`transmitter.require_private_key_jwt(certificate)` with an `OpenSSL::X509::Certificate` or a
`TlsIdentity` makes the token endpoint find the key of the client by the `x5t#S256` header of its
assertion, as Microsoft Entra ID does.

## Examples

[`examples-receiver/`](examples-receiver/README.md) holds the ports of the Spring Boot examples,
each with a README of its own, against the Keycloak of
[`examples-receiver/keycloak`](examples-receiver/keycloak) (Keycloak 26.8.3 with the `ssf-demo`
realm of the other repositories, in Docker Compose):

| Example | |
|---|---|
| [`examples-receiver/example-resource-server`](examples-receiver/example-resource-server) | A resource server that rejects the access tokens of revoked sessions. |
| [`examples-receiver/example-oidc-client`](examples-receiver/example-oidc-client) | An OIDC web application that ends its local session when the session at the identity provider is revoked. |
| [`examples-receiver/example-scim-provisioning`](examples-receiver/example-scim-provisioning) | A directory mirrored from SCIM Events. |

[`examples-transmitter/`](examples-transmitter/README.md) holds applications that are
transmitters, with the experimental [`easyssf-transmitter`](easyssf-transmitter), which is not
published:

| Example | |
|---|---|
| [`examples-transmitter/example-transmitter`](examples-transmitter/example-transmitter) | An application that publishes a CAEP session revoked event when a session ends. |
| [`examples-transmitter/example-wise-transmitter`](examples-transmitter/example-wise-transmitter) | A trust domain authority that publishes the events of the OpenID WISE profile (draft) about its workloads. |

## Compatibility with the other ports

The receiver behaves like the Java, Go, .NET, Rust and Python libraries: the same configuration
keys with the same defaults, the same verification rules and error codes, the same metric names,
and the tests carry the names of the Python tests so that the suites can be compared. Where Ruby
differs:

- Threads instead of an event loop: every method blocks, there is no async API.
- One flat `EasySsf` namespace; absent values are `nil`; durations are seconds; the HTTP client is
  a `Faraday::Connection`; the web integration is Rack.

- Messages and logs name no URL the other side provides (a poll endpoint may hold a token) and
  quote no text of somebody else: an exception that is not one of easyssf is named by its class
  (`EasySsf::Uris.reason_of`), a URL of the configuration without query, fragment and user
  information (`EasySsf::Uris.for_message`). The exception stays the `cause` of the error.
- A key of a poll response that is not Unicode cannot be reported, see [Polling](#polling).
- `Event#alias_name` is `alias` in Python, a keyword here; `Settings::EVENT_FAMILY` and
  `EVENT_ALIAS` are Strings where Python has an enumeration.

What the Java and Python libraries have and this port does not:

- **Ed25519 (`EdDSA`) keys.** RSA (`RS*`, `PS*`) and EC (`ES256`, `ES384`, `ES512`) keys are
  supported. `OKP` keys in a JWK Set are skipped, a SET signed with `EdDSA` is rejected with
  `invalid_key`, and `EdDSA` in `set-validation.accepted-algorithms` is a configuration error. A
  client assertion (`private-key-jwt`) is signed with an RSA or EC key in the other ports as well.
- **Database stores.** The stores are in memory; the `JtiDedupStore`, `TokenRevocationStore` and
  `PollAckStore` interfaces are implemented by the application
  ([Sharing state between instances](#sharing-state-between-instances)). The `data.*` settings and
  `dedup.retention` are read and validated but have no effect.
- **A Rails engine or railtie.** Rails is served by the Rack integration, see [Rails](#rails).
- **The conformance harness** that runs the OpenID conformance suite's SSF receiver test plans
  against the receiver.

## Not included

- A transmitter that is published: this is a receiver library. `EasySsf.new_set` and
  `EasySsf::Signing` make and sign SETs for tests and small senders.
  [`easyssf-transmitter`](easyssf-transmitter) is a transmitter in memory, a proof of
  concept that is built and tested with the project and **not published**: it exists to use the
  types of `easyssf-core` from the producing side and to test the receiver against something
  real, and its API may change in any release.
- An OpenTelemetry or Prometheus implementation of `Metrics`; it is a small interface, implement
  it over your meter.

## Build

```sh
bundle install
bundle exec rake test       # everything, in-process, no network, no Docker
bundle exec rubocop
bundle exec rake build      # the gems into pkg/
```

See [AGENTS.md](AGENTS.md) for the layout, the porting rules and the conventions of the code.
