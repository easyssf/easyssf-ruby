# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the other easyssf
libraries.

## [Unreleased]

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

### Added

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
