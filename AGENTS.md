# easyssf-ruby for coding agents

Read this first, then the [README](README.md) for what the library does. This file holds what is
not obvious from the code: what the repository is, how it relates to the Java original and the
Go, .NET, Rust and Python ports, the conventions it follows, and the commands that matter.

## What this is

Ruby building blocks for the OpenID Shared Signals Framework (SSF 1.0) with CAEP, RISC and SCIM
Events (RFC 9967): a framework independent, thread based **receiver** library, a Rack integration,
and an in-process test transmitter. The code sits in the authentication path of its users, so
correctness of verification beats convenience everywhere. Receiver only, no transmitter.
Apache-2.0. Status: pre-1.0, the version follows the other ports (`VERSION`, `0.10.0.dev`), at
parity with the core and the receiver of what easyssf for Java ships next as 0.10.0 (the
`Unreleased` section of its changelog; the Java checkout is on a branch with its transmitter
proof of concept, `poc/transmitter_v2`).

This is a port of [easyssf for Java](https://github.com/easyssf/easyssf), following the playbook
of easyssf-go, easyssf-rust, easyssf-dotnet and easyssf-python. The Java code is the reference for
protocol behaviour, names and tests; **the Python code is the one to port from**, module by module
and test by test; the Go code is the second opinion and the model for everything concurrent
(threads here are what goroutines are there, asyncio has no counterpart). Local checkouts are
expected at `../easyssf`, `../easyssf-go`, `../easyssf-rust`, `../easyssf-dotnet` and
`../easyssf-python`. On a protocol matter the Java code and the specification win; on a Ruby
matter this file wins.

One Bundler workspace (the root `Gemfile` takes the gems from their directories), one `EasySsf`
module. Gems, in dependency order:

| Gem | Require | Holds | Port of | Depends on |
|---|---|---|---|---|
| `easyssf-core` | `easy_ssf` | The vocabulary: `EasySsf::Claims`, SETs (`EventToken`, `SetBuilder`), subjects, `DeliveryMethod`, `Profile`, the stream types of both sides (`StreamRequest`, `StreamDelivery`, `StreamConfiguration`, `StreamStatus`, `StreamState`), `TransmitterMetadata` with `SpecVersion`, `EventTypes` with aliases and `EventFamily`, `Settings`, `ErrorCode`, `Unicode`, `Uris`, the events (`Event`, `StreamEvent`, `GenericEvent`, the typed `EasySsf::Caep`, `Risc`, `Scim`); `easy_ssf/signing` (`EasySsf::Signing`) signs SETs and needs the jwt gem | Python `easyssf-core` | stdlib |
| `easyssf-receiver` | `easy_ssf/receiver` | The receiver: verification with policies (`SetPolicy`, `MaxAgePolicy`), de-duplication, push and poll, stream management, typed handlers, event actions, revocation, session termination, metrics, `ReceiverConfig`, `Transmitter`, `Receiver`; client authentication at the token endpoint without a secret (`ClientAssertionProvider`, `ClientAssertionSigner`, the `with_...` factories of `ClientCredentialsTokenProvider`; Python's `clientauth`); `easy_ssf/rack` mounts the push endpoints and the revocation middleware on any Rack framework | Python `easyssf-receiver` (`asgi` and `wsgi` become `rack`) | core, jwt, faraday |
| `easyssf-test` | `easy_ssf/testing` | `EasySsf::Testing::TestTransmitter`: signs SETs, serves metadata and JWK Set, issues tokens (to a client with a secret, `private_key_jwt`, a client assertion or a certificate), emulates stream management and the poll endpoint, in-process through a Faraday adapter, over TLS on a loopback port for mutual TLS (`start_tls`, `new_tls_identity`); `eventually`, `during`, `ManualClock`, signing helpers | Python `easyssf-test` | core, jwt, faraday |

`easyssf-transmitter` (`easy_ssf/transmitting`, module `EasySsf::Transmitting`) is a fourth gem
that is **not published**: a transmitter in memory, a proof of concept as in the Java and
Python repositories. It depends on core, jwt and faraday, and neither core nor receiver depends on
it; its tests use `easyssf-test` and, for the end-to-end tests, `easyssf-receiver`.
`rake test` runs its tests with the others, `rake build` leaves it out. The module is not
`EasySsf::Transmitter`, which is the receiver's class for a transmitter it listens to. Port from
`../easyssf-python/easyssf-transmitter`, module by module and test by test; everything but its
SQL stores is ported (`sql.py`, `test_sql_stores.py`, and the database backends of the other
tests). Python's `oauth2` functions are module functions of `Transmitting::OAuth2`
(`o_auth2.rb`), `TransmitterObservations` has methods with a block where Python has context
managers (`sending` for `send`), a `TokenIntrospector` is anything that responds to `call`, and
`Transmitting.as_system` holds for the thread.

`examples-receiver/` holds three applications on Sinatra and Puma, each with a Gemfile of its own
that takes the gems from their directories, and `examples-receiver/keycloak`, the compose setup
with the `ssf-demo` realm shared with the other repositories: `example-resource-server` (port of
the Python example), `example-oidc-client` and `example-scim-provisioning` (ports of the Go and
Java ones). Their tests run in-process against `TestTransmitter`
(`cd examples-receiver/<name> && bundle exec rake test`).

`examples-transmitter/` holds two applications that are transmitters, with `easyssf-transmitter`
and on the same terms, not published: `example-transmitter` (a logout becomes a session revoked
event) and `example-wise-transmitter` (the events of the WISE draft, named by the application in
`lib/wise_transmitter/wise.rb`), the ports of `examples-transmitter/fastapi` of the Python
repository. Their tests run in-process too, the first with the receiver of easyssf as its
receiver.

Not ported yet: the SQL stores (core, receiver and transmitter); a Rails integration (a railtie; `easy_ssf/rack` covers what
`easyssf-receiver-fastapi` does), the conformance harness, Ed25519 keys.

## Build and test

Ruby 3.3 and up. On this machine `source scratch/env.sh` selects Ruby 3.4.4 with gem directories
of its own; without it Bundler floods the output with warnings about foreign extensions.

```sh
bundle install
bundle exec rake test                         # everything, in-process, no network, no Docker
bundle exec rake test:easyssf-receiver        # one gem
bundle exec ruby -Ieasyssf-receiver/test easyssf-receiver/test/test_verifier.rb -n /rejects/   # one file, the negative tests
bundle exec rubocop                           # CI fails on offenses; -a fixes the safe ones
bundle exec rake build                        # the gems into pkg/
```

- Tests are Minitest (`class VerifierTest < Minitest::Test`, `def test_rejects_set_signed_with_unknown_key`),
  one `test/test_<module>.rb` per Python test module, `require "test_helper"` first.
- The tests need no network and no Docker: `TestTransmitter` answers in-process through the
  Faraday connection it hands out (`transmitter.client`), whose adapter routes the transmitter's
  host to its handler and refuses every other host. Time-dependent tests use `eventually`,
  `during` and a `ManualClock` moved by hand; no `sleep` of more than a few milliseconds in a test.
  `EasySsf::Testing.client_for(a, b)` routes to several, and its block is an interceptor that sees
  every `Testing::Request` first: it answers (a `Response`, a status, `[status, headers, body]`),
  raises (`Faraday::ConnectionFailed`, `Faraday::TimeoutError`) or returns `nil` to let the request
  through. That block is what a wrapping transport or `httpx.MockTransport` is in the Python tests.
  A held long poll ends early when `request.options.context[:cancelled]` (a callable) returns
  true or on `transmitter.release_polls`. The one exception to "no socket": mutual TLS needs a
  handshake, so those tests serve the transmitter on a loopback port with
  `transmitter.start_tls(...) { |server| ... }` and call it with `server.client(identity)`.
- `EasySsf::Testing.shared_key` is one 2048 bit RSA key per process, a `SigningKey` (`key_id`,
  `key` the `OpenSSL::PKey`); `generate_key(bits, key_id)` always makes a fresh key, for SETs the
  receiver must reject.
- `scratch/` is ignored by git: put plans, notes and throwaway scripts there, not into the tree.
- Do not commit, push, tag or publish unless asked.

## Porting from Python

- The Python distribution maps to the gem and the test module to the test file
  (`tests/test_verifier.py` is `test/test_verifier.rb`), but a Python module does not map to one
  file: **the files follow the Zeitwerk naming convention**, see below. What `verifier.py` holds
  is in `verifier.rb`, `verifier_options.rb`, `jwt_verifier.rb` and `issuer_routing_verifier.rb`.
- **One class or module per file, the path is the constant path.** The directory is `easy_ssf`
  after the `EasySsf` module: `EasySsf::JwtVerifier` is `easyssf-receiver/lib/easy_ssf/jwt_verifier.rb`,
  `EasySsf::OAuth2Config` is `o_auth2_config.rb`, `EasySsf::Caep::Event` is `easy_ssf/caep/event.rb`,
  `EasySsf::Internal::ConfigSection` is `easy_ssf/internal/config_section.rb`; `Data.define` and
  `Struct.new` constants count as classes. A constant nested in a class, or in a module
  that has no directory (`Poller::Run`, `Claims::ParseError`), stays in the file of its parent. The gems do not depend on Zeitwerk: the
  entry point of each gem requires its files in dependency order with `require_relative`, and a
  new file is added there. The entry points are files of the convention too: `easy_ssf.rb` (the
  core and the `EasySsf` module), `easy_ssf/signing.rb`, `easy_ssf/receiver.rb` (also the
  `Receiver` class), `easy_ssf/rack.rb` and `easy_ssf/testing.rb`. `test/test_layout.rb` of every
  gem fails for a file that does not define the constant its path names and for a class or
  module that is not in its file. No file name may exist in two gems.
- What is not a class or module has no file of its own: a scalar constant of `EasySsf`
  (`EasySsf::MAX_SET_SIZE`), a module function (`EasySsf.for_event`) and the helpers of
  `EasySsf::Internal` live in the file of the class or module they belong to (`MAX_SET_SIZE` in
  `verifier.rb`, `for_event` in `handler.rb`, `EasySsf.exchange` in `http_response.rb`), reopening
  `module Internal` or `class << self` there. `EasySsf.logger` and `SYSTEM_CLOCK` belong to the
  module itself and are in `easy_ssf/receiver.rb`. The examples own their module, so its
  constants and functions are in the namespace file (`lib/resource_server.rb`).
- A file lists the standard library and gems it uses (`require "json"`), not its siblings.
  Split a class that would exceed about 800 lines.
- Port a module with its tests, the negative tests (the SET that must be rejected) before the
  positive ones, and keep the test names: `test_rejects_set_signed_with_unknown_key` stays as it
  is, so that the six suites can be compared. Every Python test has its Ruby test unless it tests
  something Python-only (async versus sync callables, cancellation of a task); say so in a comment
  where a test was left out or changed.
- **One flat namespace.** Everything public is a constant of `EasySsf`: `EasySsf::Receiver`,
  `EasySsf::ReceiverConfig`, `EasySsf::JwtVerifier`, `EasySsf::EventToken`. Python submodules that
  are namespaces of their own stay modules: `EasySsf::Caep`, `Risc`, `Scim` (the typed events,
  `Caep::Event`, `Caep::Kind`), `EasySsf::Subjects`, `EasySsf::EventTypes` (the URI constants *and*
  the functions of Python's `event_types`), `EasySsf::Claims` (the accessors), `EasySsf::Signing`,
  `EasySsf::Rack`, `EasySsf::Testing`. Python module-level functions become module functions of
  `EasySsf` (`EasySsf.new_set`, `EasySsf.for_event`) or, when they belong to a class, class methods.
  Module-level constants become constants of `EasySsf` (`EasySsf::MAX_SET_SIZE`). Private helpers
  are `private`, `private_constant` or live in `module EasySsf::Internal` (not API).
- Names follow Python in Ruby case. Properties are plain readers (`token.issuer`), boolean
  properties and `is_x` become predicates (`subject.complex?`, `subject.has_user?`,
  `EventTypes.caep_event?`), `__call__` is `call`, `__repr__` is `inspect`, `__eq__`/`__hash__`
  are `==`, `eql?` and `hash`, `from_mapping` is `from_hash`. Acronyms are words: `JwkSetSource`,
  `HttpJwkSetSource`, `jti`, `set_id`. Arguments that are optional in Python are keyword
  arguments in Ruby; builders keep their chainable methods.

## Code conventions

- **Ruby 3.3 and up**, `# frozen_string_literal: true` in every file, `rubocop` clean with the
  root `.rubocop.yml` (line length 120, double quotes). Every public class, module, method and
  constant has a comment (RDoc: `+code+`, `<tt>a.b</tt>`) that starts with what it is. No runtime
  dependencies beyond jwt, faraday and logger; no ActiveSupport.
- **Absent is `nil`, never `""`.** Where Python and Go return `""` for a missing string, Ruby
  returns `nil` (`subject.session_id`, `token.txn`, `metadata.status_endpoint`), because `""` is
  truthy. Lists that are absent are empty Arrays. When porting a Python truthiness test
  (`if not value:`), write out what it means: `value.nil?`, `value.empty?`, `Claims.blank?(value)`;
  `0`, `""` and `[]` are truthy in Ruby. Optional string arguments accept `nil` and blank alike.
- **Raw claims are Hashes with String keys** as `JSON.parse` returns them, never symbolized. The
  accessors in `EasySsf::Claims` (`string_member`, `object_member`, `as_int`, `strings`,
  `audiences`, `event_timestamp`, `parse`) read what any JSON decoder produces. Typed accessors sit
  on top. Where Go sorts member names, keep the order received unless the Go code says why it sorts.
- **Lenient factories return `nil`** (`EventToken.from_claims`, `SubjectIdentifier.from_claims`),
  no exceptions in library code for input that does not fit. Errors are classes under
  `EasySsf::Error` (`error.rb`), each in its file: `RejectedError(code, description)` carries the RFC 8935
  code, `TransmitterUnavailableError` is temporary, `InProgressError`, `HandlingError`,
  `StoreError`, `ConfigurationError(failures)`, `StreamError` and `IssuerMismatchError`; callers rescue
  classes, never match messages. A wrong argument of the programmer is an `ArgumentError`
  (Python's `ValueError`/`TypeError`). Never `rescue Exception`; `rescue StandardError` where
  Python catches `Exception`.
- **Enumerations.** Sets the specification may extend are open: subject formats, error codes and
  event type URIs are String constants grouped in a module (`Format::ISS_SUB`,
  `ErrorCode::INVALID_KEY`), and the typed events keep an `OTHER` kind. Closed sets subclass
  `EasySsf::Enum` (`DeliveryMethod::PUSH`, `SubjectCompatibilityMode`, `StreamRegistrarState`,
  `ProcessingOutcome`): frozen instances, `to_s` the configuration name, `Enum.of(:push)` accepts
  the instance, the name or a Symbol at API boundaries.
- **Threads, no event loop.** Everything is a plain blocking method: the stores, `Verifier#verify`,
  `PushHandler#handle`, the handlers. Python's `async def` and `await` simply go; there is no
  sync/async distinction to detect, a handler is anything that responds to `call` (a Proc, a
  Method, an object). Background work (`StreamRegistrar`, `Poller`, `Transmitter`, `Receiver`) runs
  in `Thread`s owned by the component: `start` returns at once, `stop` signals the thread through
  a Mutex and ConditionVariable it waits on (never `Thread#kill` or `raise`, never a bare `sleep`
  that `stop` cannot interrupt) and joins it. Where Python cancels a task, set a flag and wake the
  waiter. Every component is safe for concurrent use: guard mutable state with a `Mutex`, do not
  hold it across I/O or a handler call. Python's `asyncio.Lock` around a refresh becomes a Mutex
  that serializes the refresh. Set `Thread#name` and `report_on_exception = false` on threads the
  library starts and log what they die of.
- **Interfaces are duck types, documented as modules.** Where Python has a `typing.Protocol`
  (`Verifier`, `JwkSetSource`, `JtiDedupStore`, `TokenRevocationStore`, `PollAckStore`,
  `SessionTerminator`, `TokenProvider`, `Authorizer`, `Handler`, `PushEndpoint`,
  `ClientAssertionProvider`, `KnowsIssuer`), Ruby has a module of the same name whose methods
  raise `NotImplementedError` and carry the contract in their comments; implementations `include`
  it. Code never checks `is_a?(TheProtocol)`; optional capabilities (Python's `runtime_checkable`
  protocols such as `TokenInvalidator` and `KnowsIssuer`) are checked with `respond_to?`. Where
  Python accepts a callable or an object (`as_handler`), accept anything that responds to `call`
  as well as the object.
- **Options are keyword-initialized value objects.** Python's frozen dataclasses are `Data.define`
  with defaults in `initialize` (see `StreamStatus` in `stream_status.rb`); mutable dataclasses
  (`Transmitter`, the `ReceiverConfig` tree) are plain classes with `attr_accessor` and a keyword
  `initialize`. `Receiver.new(config, handlers:, http_client:, clock:, metrics:, dedup_store:, ...)`
  takes its parts as keyword arguments. `ReceiverConfig.from_hash` reads kebab-case (and
  snake_case, and Symbol) keys from any Hash (a parsed YAML or JSON file), durations as `"30s"`,
  `"24h"` or seconds. `ReceiverConfig#validate` reports every failure at once and is pure.
- **Time is `Time` in UTC, durations are Numeric seconds** (Integer or Float; Python's
  `timedelta(minutes=5)` is `300`). Components that measure time take a `clock:`, anything that
  responds to `call` and returns a Time (`EasySsf::SYSTEM_CLOCK` by default); tests pass a
  `ManualClock`. Measure elapsed time with `Process.clock_gettime(Process::CLOCK_MONOTONIC)`.
- **The HTTP client is a `Faraday::Connection`** (`http_client:`), the counterpart of
  `httpx.AsyncClient`; the default is `Faraday.new` with the default adapter and no middleware.
  Calls to the transmitter go through `EasySsf.exchange` / `EasySsf.send_request` in
  `http_response.rb` (Python's `exchange`/`send`; `send` is taken in Ruby): a per-call
  timeout (`request.options.timeout`), the `Authorizer` of the transmitter, which gets the
  `Faraday::Request` and sets headers on it, retries per `RetryOptions` on connection errors
  (`Faraday::ConnectionFailed`, `Faraday::TimeoutError`) and 408/429/5xx, one more try after a
  401 when the authorizer responds to `invalidate` and authorizes the request differently
  afterwards: a token that did not change is not sent twice. Faraday does not follow redirects and the receiver follows them by hand
  through `UriPolicy#check_redirect`; never add the follow-redirects middleware, never
  `raise_error`. Responses are read whatever their status; the receiver's own `HttpResponse`
  (status, headers, body) is what the rest of the code sees. Python's request `extensions` are
  `request.options.context` (a Hash).
- **The jwt gem checks the signature only.** The header is read first so that `typ`, `alg` and
  `kid` failures carry our error codes, then `JWT::EncodedToken#verify_signature!(algorithm:, key:)`
  is given the one algorithm the header names and the one key selected from the JWK Set
  (`JWT::JWK.new(hash).verify_key`). Never `JWT.decode` with claim verification: every claim rule
  and every error code of RFC 8935 is in `JwtVerifier`, because a SET has no `exp`. RSA (RS and PS)
  and EC keys are supported; Ed25519 (`EdDSA`, Python's `OKPKey`) is not yet, the jwt gem needs an
  extension gem for it. Keys are `OpenSSL::PKey` objects, JWKs are Hashes with String keys. The
  private key of a client assertion is read with `EasySsf.load_private_key`, which always gives
  OpenSSL a password, so that it never asks for one on the terminal; the client certificate of
  mutual TLS is the one of the `Faraday::Connection` given as `http_client:`, there is no setting
  for it.
- **Secrets compare in constant time** (`OpenSSL.secure_compare`, on digests when the lengths may
  differ) and never appear in `inspect` or logs (`client_secret`, `expected_auth_header`, tokens):
  a class that holds one overrides `inspect`.
- **Logging** is a stdlib `Logger`: components take `logger:` and default to `EasySsf.logger`
  (a `Logger` on `$stderr` at `WARN`; `EasySsf.logger = ` replaces it). Python's `extra={...}`
  attributes go at the end of the message as `key=value` pairs (`jti=... transmitter=...`). Pass
  blocks (`logger.debug { "..." }`) for messages that cost something. Metrics are the `Metrics`
  module under the Java names, `NoopMetrics` by default.
- **Rack is spoken, not required.** `easy_ssf/rack` returns `[status, headers, body]` with
  lowercase header names and reads `env` directly; the rack gem is a development dependency only.
- **Protocol facts carry their source.** Comments cite the specification and section (`SSF 1.0
  8.1.4.1`, `RFC 9967, section 2.4`) and name the real-world deviation they tolerate. Keep the
  comments of the Python code, in Ruby terms.
- **Strict by default, lenient by configuration.** The receiver rejects what the specification
  forbids and tolerates older drafts or known transmitter quirks only behind an explicit mode
  (`SubjectCompatibilityMode::LEGACY`, `allow-insecure-http`).
- **A transmitter speaks for its own issuer only.** `EventContext#subject_issuers` are the `iss`
  of the SET and what `subject-issuers` adds; a handler that acts on users, sessions or tokens
  checks `subject_issuer?` for a subject that names an issuer and matches within the issuers for
  one that names none (`EasySsf.subject_matches_within?`). The signature of a SET proves who sent
  it, not that the sender is responsible for the subject. `SessionTerminator#terminate_sessions`
  takes the issuers as an argument, as in Go and Python, where Java has a default method: the
  argument cannot be overlooked, and a terminator that takes the subject only is refused with an
  `ArgumentError` when it is wrapped (a Proc too, which would drop the argument silently).
- **The unverified issuer of a SET is not kept anywhere.** A metric tag, a log attribute that
  becomes a label: only after `Processor#known_issuer` (the optional `knows_issuer?` of a
  `Verifier`) said it is a transmitter of the receiver; `nil` otherwise.
- **A push endpoint is a `PushEndpoint`**: `authenticate(header)` before the body is read, then
  `handle(header, body)`. `PushHandler` is the one for all transmitters,
  `PushHandler#for_transmitter(issuer)` the one of a single transmitter, and
  `Receiver#push_endpoints` maps the paths `push.endpoints` asks for to them; `EasySsf::Rack`
  serves that mapping and nothing else decides which endpoints exist.
- **Handlers are idempotent** and a SET that any handler fails on is delivered again.
- **No URL of the other side in a message or a log, and no text of somebody else.** A poll
  endpoint, a JWK Set URL and the endpoints of the metadata are the transmitter's and may hold a
  token: a message says what failed and not where ("Poll request failed with status 503", "GET
  at the configuration endpoint of the transmitter failed"). A URL of the configuration (issuer,
  metadata location, token endpoint) is named with `Uris.for_message`, without query, fragment
  and user information. An exception that easyssf did not raise is named by its class
  (`Uris.reason_of`, `Uris.type_name`), never by its message, in the message of an error as in a
  log line; it stays the `cause`. Of an error response only a code that is known is taken
  (`EasySsf.known_error_code`). A new message follows this, and a test asserts that a secret in
  a URL does not show.
- **What an application says and what a peer sent are read differently.** Event types an
  application lists are resolved with `EventTypes.resolve_all`: an alias in any case, the name
  of a family for all its event types, and a name that is none of these is refused. What a
  transmitter sent is event types and nothing else (`StreamRequest.as_sent`, `from_claims`):
  lenient, never expanded, never a reason to fail but where a strict parser is asked for
  (`StreamRequest.parse`, which names the member it refuses).
- **A policy is asked after verification, never instead of it**, and a verifier never loses one:
  `EasySsf.apply_policies` adds to a `JwtVerifier` what it does not have (`==`) and wraps any
  other verifier.
- **The json gem refuses a lone surrogate escape** (RFC 8259, section 8.2) since 2.10 and has no
  option for it. The verifier still checks (`Unicode.unicode?`) for the versions before; the
  poller reads a refused poll response once more with `Unicode.without_lone_surrogates`, and a
  key that was changed that way cannot be reported, where Java and Python report it.
- Value objects are frozen where nothing mutates them. `freeze` is shallow: what a handler gets
  is frozen at any depth, so an `EventToken` copies its claims and freezes every Hash, Array and
  String in the copy (`Internal.frozen_copy`), and a handler cannot change what the next handler
  or the dedup store sees. In memory a SET is keyed by `EventToken#identity`, the pair of issuer
  and `jti`; `idempotency_key` is their joined text as the other ports have it, which two pairs
  can share.

## Documentation that changes with the code

- `README.md` is the user document. A new setting, alias, subject format or handler is documented
  there in the same change.
- `CHANGELOG.md` follows Keep a Changelog; add to the `Unreleased` section.
