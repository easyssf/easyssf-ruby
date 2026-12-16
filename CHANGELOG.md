# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the other easyssf
libraries.

## [Unreleased]

### Added

- `easyssf-core`: the vocabulary of the Shared Signals Framework, ported from easyssf-python:
  SETs (`EventToken`, `SetBuilder`), subjects (RFC 9493 and complex subjects), event types with
  aliases, the typed CAEP, RISC and SCIM events, `StreamConfiguration`, `TransmitterMetadata`, and
  `EasySsf::Signing` for signing SETs.
- `easyssf-receiver`: the receiver, ported from easyssf-python on threads instead of asyncio:
  verification, de-duplication, push and poll delivery, stream management, typed handlers, token
  revocation, session termination, metrics, `ReceiverConfig`, `Receiver`, and the Rack
  integration `easyssf/receiver/rack`.
- `easyssf-test`: `EasySsf::Testing::TestTransmitter`, an in-process transmitter behind a Faraday
  adapter, with `eventually`, `during`, `ManualClock` and the signing helpers.
- `examples/`: a resource server that rejects access tokens of revoked sessions, an OIDC client
  that ends its local session, and a directory mirrored from SCIM Events, on Sinatra and Puma,
  with the Keycloak setup of the other easyssf repositories.
