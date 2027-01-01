# Example: resource server on Sinatra

An OAuth2 resource server that rejects access tokens once their Keycloak session was revoked. The
identity provider is both the issuer of the access tokens and the SSF transmitter: on startup the
application registers a stream for CAEP `session-revoked` events with the service account of its
Keycloak client, Keycloak pushes the SET when a session ends, and the receiver's revocation store
makes the next API call with that session's token fail. The port of the Spring Boot
`example-resource-server` of the Java library after the Python one, not published.

The application contains no SSF specific code apart from the receiver configuration
(`ResourceServer.receiver_config`) and a handler that logs the events (`ResourceServer.audit`),
both in [`lib/resource_server.rb`](lib/resource_server.rb): `EasySsf::Receiver` assembles the receiver,
`EasySsf::Rack` provides the push endpoint, the health endpoint and the guard that rejects what
the events revoked. What Spring Security does for the Java example is application code here:
[`access_tokens.rb`](lib/resource_server/access_tokens.rb) validates the access tokens with the jwt gem and the keys
of the transmitter, which the receiver fetches anyway. Keycloak is the authorization server; the
application only consumes its tokens.

| File | |
|---|---|
| [`lib/resource_server.rb`](lib/resource_server.rb) | The receiver configuration (issuer, client credentials, the stream to register, PUSH or POLL), the receiver with the handler that logs events, the Rack application of receiver and API |
| [`lib/resource_server/access_tokens.rb`](lib/resource_server/access_tokens.rb) | Validates an access token: signature, `iss`, `exp`, `nbf`; the `AccessToken` it returns and the `AuthError` it raises have files of their own |
| [`lib/resource_server/api.rb`](lib/resource_server/api.rb) | The Sinatra API |
| [`bin/resource-server`](bin/resource-server) | Starts the receiver and Puma |

## Run

Ruby 3.3 or later. Start the Keycloak of [`examples-receiver/keycloak`](../keycloak) first:

```sh
cd examples-receiver/keycloak
docker compose up
```

- Admin console: <http://localhost:8080> (`admin` / `admin`), realm `ssf-demo`
- Users: `tester` / `test` and `bob` / `bob`

The database lives in `keycloak/data` and survives `docker compose down`; the realm is only
imported into an empty database, so delete `data/` to re-import `ssf-demo-realm.json`. The clients
are `example-resource-server`, `example-poll-receiver` and `example-oidc-client`, each with a
service account that may manage streams (`ssf.read`, `ssf.manage`) and the push URL of its
application in `ssf.validPushUrls`; `example-cli` is a public client for `curl`.

Then, in this folder:

```sh
bundle install
bundle exec bin/resource-server            # PUSH stream of the client example-resource-server, listens on :8081
bundle exec bin/resource-server --poll     # POLL stream of the client example-poll-receiver, polled every 2 s
```

| Endpoint | |
|---|---|
| `GET /api/me` | The user of the access token; `401` without a valid token or once its session was revoked |
| `GET /health` | The health of the receiver: transmitter, stream and, with `--poll`, the poller; `503` when unhealthy |
| `POST /ssf/push` | The push endpoint Keycloak delivers to, authenticated with the header the stream was registered with |

`SSF_TRANSMITTER_ISSUER`, `SSF_TOKEN_URI`, `SSF_CLIENT_ID`, `SSF_CLIENT_SECRET` and `SSF_PUSH_URL`
override the defaults, which are the clients of the `ssf-demo` realm. `SSF_PUSH_URL` is how the
transmitter reaches the application (`http://host.docker.internal:8081/ssf/push` for Keycloak in
Docker) and must be allowed by `ssf.validPushUrls` of the client. `--listen [host]:port` changes
the address. The application works with any SSF transmitter that sends CAEP `session-revoked`
events and is the issuer of the access tokens.

The application manages its own stream: on startup it authenticates with the service account of
its Keycloak client and registers a PUSH stream for it (`Created SSF stream …`), after a restart
it finds it again (`Using existing SSF stream …`). If you delete a stream in the admin console,
the application creates a new one on its next start. It starts without Keycloak, too, and keeps
trying to register; `/health` says `degraded` until it succeeded.

Puma runs in single mode, one process with a pool of threads. The receiver registers its stream
and polls on threads of its own, which do not survive a fork, and it keeps the revocations in
memory: with forked workers a SET pushed to one worker would revoke nothing in the others. An
application with several workers or instances gives the receiver a shared `revocation_store:` and
starts it in every worker (see `EasySsf::Rack.start`).

## Try it

```sh
KC=http://localhost:8080/realms/ssf-demo/protocol/openid-connect

# log in as tester and call the API
TOKENS=$(curl -s $KC/token -d grant_type=password -d client_id=example-cli -d username=tester -d password=test)
ACCESS_TOKEN=$(echo "$TOKENS" | jq -r .access_token)
REFRESH_TOKEN=$(echo "$TOKENS" | jq -r .refresh_token)

curl -i localhost:8081/api/me -H "Authorization: Bearer $ACCESS_TOKEN"    # 200

# end the session in Keycloak ...
curl $KC/logout -d client_id=example-cli -d refresh_token=$REFRESH_TOKEN

# ... the access token has not expired, but is rejected within a few seconds
curl -i localhost:8081/api/me -H "Authorization: Bearer $ACCESS_TOKEN"    # 401, error="invalid_token"
```

The log of the resource server shows the stream it registered on startup and the event:

```
 INFO -- easyssf: Created SSF stream stream=2872c36e-… delivery=urn:ietf:rfc:8935 endpoint=http://host.docker.internal:8081/ssf/push events=["CaepSessionRevoked"] audience=["example-resource-server/2872c36e-…"]
DEBUG -- easyssf: Received SET jti=177a0265-… transmitter=http://localhost:8080/realms/ssf-demo delivery=push events=CaepSessionRevoked
 INFO -- easyssf: revoked access tokens of session event=CaepSessionRevoked session=Q1k9hXB3… issuer=http://localhost:8080/realms/ssf-demo
 INFO -- resource_server: Security event event=CaepSessionRevoked user=ddabc458-… session=Q1k9hXB3… delivery=push idempotency_key=http://localhost:8080/realms/ssf-demo::177a0265-…
DEBUG -- easyssf: Rejecting a revoked access token subject=ddabc458-…
```

The same walk-through as requests for the HTTP client of IntelliJ IDEA or VS Code's REST Client:
[`example-resource-server.http`](example-resource-server.http) (hosts in `http-client.env.json`,
environment `local`).

## POLL instead of PUSH

```sh
bundle exec bin/resource-server --poll
```

The application registers a POLL stream for the client `example-poll-receiver` and asks Keycloak
for events every two seconds (RFC 8936); Keycloak does not have to reach the application, so
`SSF_PUSH_URL` plays no part. The walk-through is the same, the log line of the SET says
`delivery=poll`, and `/health` shows the poller. The push endpoint is still mounted but nothing is
delivered to it.

## Test

```sh
bundle exec rake test      # in-process, no Keycloak, no network
```

The tests run the application against the in-process `EasySsf::Testing::TestTransmitter` of
`easyssf-test`: the stream is registered, a pushed (or polled) SET revokes the session, `/api/me`
answers `200` before and `401` after, and the `401` challenges for a missing, foreign, forged or
expired token are the ones of RFC 6750.
