# Examples

Three applications that receive security events with easyssf-ruby, the Ruby ports of the
[Spring Boot examples](https://github.com/easyssf/easyssf/tree/main/easyssf-receiver-spring-boot-examples)
of the Java library. Two of them work with Keycloak as SSF transmitter, on the same realm as the
examples of the Java, Go, Rust, .NET and Python repositories. They are not published as gems; each
has a Gemfile of its own that takes the easyssf gems from this repository.

| | Port | |
|---|---|---|
| [`keycloak/`](keycloak) | 8080 | Docker Compose setup: Keycloak 26.8.3 with the `ssf` feature and the pre-configured `ssf-demo` realm |
| [`example-resource-server/`](example-resource-server) | 8081 | OAuth2 resource server. Rejects access tokens once their Keycloak session was revoked. Has a `--poll` profile. |
| [`example-oidc-client/`](example-oidc-client) | 8082 | Web application with an OpenID Connect login. Ends its local session once the Keycloak session was revoked. |
| [`example-scim-provisioning/`](example-scim-provisioning) | 8083 | A user directory mirrored from SCIM Events (RFC 9967). Brings its own demo SCIM provider, no Keycloak needed. |

All three run on Sinatra and Puma. The SSF part of each is the receiver configuration, the lines
that mount `EasySsf::Rack.push_app_for(receiver)` and `EasySsf::Rack.health_app(receiver)` (the
SCIM example polls and mounts the health only), and one handler or session store; the rest is the
application. Keycloak is the authorization server
here, so the resource server validates Keycloak's access tokens with the jwt gem and the OIDC
client does the authorization code flow itself; neither needs an OAuth provider library.

## Start Keycloak

```sh
cd examples-receiver/keycloak
docker compose up
```

- Admin console: <http://localhost:8080> (`admin` / `admin`), realm `ssf-demo`
- Users: `tester` / `test` and `bob` / `bob`

The database lives in `keycloak/data` and survives `docker compose down`. The realm is only
imported into an empty database, so delete `data/` to import `ssf-demo-realm.json` again. The
clients are `example-resource-server`, `example-poll-receiver` and `example-oidc-client`, each with
a service account that may manage streams (`ssf.read`, `ssf.manage`) and the push URL of its
application in `ssf.validPushUrls`; `example-cli` is a public client for `curl`.

The applications manage their own streams: on startup each authenticates with the service account
of its client and registers a stream (`Created SSF stream …`), and after a restart it finds that
stream again (`Using existing SSF stream …`).

## Run an example

```sh
cd examples-receiver/example-resource-server
bundle install
bundle exec bin/resource-server
```

`bin/oidc-client` and `bin/scim-provisioning` start the other two the same way. The README of
each example has the walk-through.

## Tests

```sh
cd examples-receiver/example-resource-server
bundle exec rake test
```

The tests of every example run in-process, without Keycloak and without a socket, against the
`TestTransmitter` of `easyssf-test`. The SCIM example uses it at runtime as well, as the
transmitter of its demo provider.
