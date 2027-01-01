# example-oidc-client

A web application that logs users in with Keycloak and ends the local session once the Keycloak
session was revoked or the user's credentials changed. Keycloak is both the identity provider
(OpenID Connect) and the SSF transmitter: it reports the end of a session with a CAEP
`session-revoked` event, the receiver of the application verifies the SET and removes the session
from the session store. The page of the logged-in user notices within a few seconds, without a
call to Keycloak and without back-channel or front-channel logout.

It is the Ruby port of the Spring Boot `example-oidc-client` of the Java library and of the
`oidc-client` example of the Go port, with the same port (8082), paths, environment variables and
Keycloak realm.

The stack is Sinatra on Puma. The application contains no SSF code apart from

- the receiver configuration (`OidcClient::Config#receiver_config` in `lib/oidc_client/config.rb`),
- the lines that mount the receiver (`OidcClient.build` in `lib/oidc_client.rb`):
  `EasySsf::Rack.push_app_for(receiver)` at `/ssf/push`, `EasySsf::Rack.health_app(receiver)` at
  `/health`,
- the session store (`OidcClient::Sessions` in `lib/oidc_client/sessions.rb`), which is the
  `EasySsf::SessionTerminator` of the receiver: `terminate_sessions(subject, issuers)` deletes the
  sessions whose user `EasySsf.subject_matches_within?` finds in the subject of the event, among
  the users of the issuers the transmitter is responsible for.

`lib/oidc_client/oidc.rb` is the login, which Spring Security does for the Java example: discovery,
the authorization code flow with state, nonce and PKCE, the ID token verified with the jwt gem
against the JWK Set of Keycloak, and the RP-initiated logout. `lib/oidc_client/app.rb` has the
pages.

## Run it

Ruby 3.3 or newer, and Docker for Keycloak.

```sh
# Keycloak 26.8 with the ssf feature and the ssf-demo realm, on http://localhost:8080
cd examples-receiver/keycloak
docker compose up

# the application, on http://localhost:8082
cd examples-receiver/example-oidc-client
bundle install
bundle exec bin/oidc-client
```

`bin/oidc-client --listen :9000` listens elsewhere (`[HOST]:PORT`, every interface by default, as
Keycloak in Docker has to reach the push endpoint). `bundle exec puma --port 8082` runs the same
application from `config.ru`.

| Variable | Default | |
|---|---|---|
| `KEYCLOAK_ISSUER` | `http://localhost:8080/realms/ssf-demo` | the realm: issuer of the ID tokens and of the SETs |
| `KEYCLOAK_CLIENT_SECRET` | `example-oidc-client-secret` | the secret of the client `example-oidc-client` |
| `BASE_URL` | `http://localhost:8082` | where browsers reach the application; the redirect URI is `BASE_URL/login/oauth2/code/keycloak` |
| `SSF_PUSH_URL` | `http://host.docker.internal:8082/ssf/push` | how Keycloak in Docker reaches the push endpoint; must be allowed by `ssf.validPushUrls` of the client |

On startup the application authenticates with the service account of its client and registers a
PUSH stream for `CaepSessionRevoked` and `CaepCredentialChange` (`Created SSF stream ...` in the
log); after a restart it finds the stream again (`Using existing SSF stream ...`). It starts
without Keycloak as well: `/health` reports `degraded` and the receiver keeps trying to register
the stream, the login answers with an error page until Keycloak is there.

## Walk-through

1. Open <http://localhost:8082>. The application sends you to Keycloak; log in as `tester` /
   `test` (or `bob` / `bob`). The page shows the subject, the Keycloak session (`sid`) and the
   local session, and checks `/auth/check` every five seconds.
2. End the Keycloak session: in the [account console](http://localhost:8080/realms/ssf-demo/account)
   under *Account security → Device activity → Sign out*, or in the
   [admin console](http://localhost:8080) (`admin` / `admin`, realm `ssf-demo`) under *Users →
   tester → Sessions → Sign out* or *Sessions → Sign out*. Changing the password in the account
   console ends all sessions of the user.
3. Keycloak pushes a SET to `/ssf/push` within a few seconds. The log of the application shows

   ```
   Received SET jti=... transmitter=http://localhost:8080/realms/ssf-demo delivery=push events=CaepSessionRevoked
   revoked access tokens of session event=CaepSessionRevoked session=... issuer=http://localhost:8080/realms/ssf-demo
   terminated session(s) event=CaepSessionRevoked terminated=1 subject=session ...
   ```

4. The page notices that its session is gone (`/auth/check` answers 401) and reloads, or reload it
   yourself: the application sends you to the login. If you ended only the one session and are
   still logged in to Keycloak elsewhere, Keycloak logs you in again at once, with a new session.

*Log out here (and in Keycloak)* on the page is the other direction: it ends the local session and
the Keycloak session (RP-initiated logout).

| Path | |
|---|---|
| `GET /` | the page of the logged-in user; the login otherwise |
| `GET /login` | starts the login with Keycloak |
| `GET /login/oauth2/code/keycloak` | the redirect URI of the login |
| `GET /auth/check` | 200 with the session as JSON, 401 without a session |
| `POST /logout` | ends the local session and the Keycloak session |
| `POST /ssf/push` | the push endpoint of the receiver; Keycloak sends the `Authorization` header the stream was created with |
| `GET /health` | the health of the receiver: its transmitter and its stream (503 when unhealthy) |

## How the session ends

The sessions are server-side: an in-memory store, keyed by a random id in the `SESSION` cookie
(`HttpOnly`, `SameSite=Lax`), that holds the claims of the ID token the user logged in with. That
is what makes it possible to end them from outside a request. The receiver calls
`Sessions#terminate_sessions` with the subject of the event and the issuers the transmitter is
responsible for, here the realm of Keycloak, which issues the ID tokens as well; for a
`session-revoked` event of Keycloak the subject is the user (`iss_sub`) and the session (`sid`),
and the store deletes the session whose ID token has that `sid`. A `credential-change` event ends all sessions of the user.

`OidcClient::RevocationCheck` shows the second way, for a session store that cannot be searched
by user: a Rack middleware that asks the revocation store of the receiver
(`receiver.token_revocation_store`) on every request whether the session or its user was revoked
after the login. One of the two suffices.

The store lives in the memory of one process, so the application runs Puma in single mode. With
several workers or instances the sessions belong into a shared store, and so do the dedup and
revocation stores of the receiver.

## Tests

```sh
bundle exec rake test
```

The tests need neither Keycloak nor the network: the `TestTransmitter` of `easyssf-test` signs the
SETs and, with a discovery document and a token endpoint on top, plays the OpenID Provider for the
login. `test/test_app.rb` drives the application with rack-test: a session exists, a
`session-revoked` SET for its `sid` is pushed to `/ssf/push`, the session is gone and the next
request is sent to the login; a SET for another session leaves it alone. `test/test_oidc.rb` has
the login (state, nonce, PKCE, the callback, the validation of the ID token), `test/test_sessions.rb`
the session store, the port of `sessions_test.go` of the Go example.
