# example-transmitter

An application on Sinatra that is an SSF transmitter and nothing else, with the experimental
[`easyssf-transmitter`](../../easyssf-transmitter): a proof of concept that keeps its streams and
its outbox in memory. Not published. The port of the Spring Boot `example-transmitter` of the Java
library and of `examples-transmitter/fastapi/transmitter` of the Python port.

```sh
bundle install
bundle exec bin/transmitter                      # http://localhost:9000
SSF_INSECURE_PUSH_URLS='http://localhost:8081/*' bundle exec bin/transmitter   # to push to a receiver without TLS
```

`SSF_ISSUER`, `SSF_RECEIVER_TOKEN` (`example-receiver-token`) and `SSF_INSECURE_PUSH_URLS`
override the defaults, `--listen host:port` where it listens.

| | |
|---|---|
| `GET /.well-known/ssf-configuration` | the transmitter metadata |
| `GET /jwks` | the keys its SETs are signed with |
| `/streams`, `/status`, `/subjects/add`, `/subjects/remove`, `/verify`, `/poll/{stream_id}` | stream management and poll delivery, for the receiver with the token `example-receiver-token` |
| `POST /logout` | the one endpoint of the application: `{"user": "alice", "session": "s1"}` publishes a CAEP session revoked event |

```sh
TOKEN=example-receiver-token
# a receiver creates its stream, which it polls
curl -s -X POST localhost:9000/streams -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"delivery": {"method": "urn:ietf:rfc:8936"}, "events_requested": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}'
# something happens in the application
curl -s -X POST localhost:9000/logout -H 'Content-Type: application/json' -d '{"user": "alice", "session": "s1"}'
# the receiver fetches the SETs: the verification event of the new stream and the session revoked event
curl -s -X POST localhost:9000/poll/<stream_id> -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

## Where the SSF code is

[`lib/example_transmitter.rb`](lib/example_transmitter.rb) makes the transmitter
(`ExampleTransmitter.transmitter`): its issuer, the two events it supports, where it may push
without TLS, and that a new stream gets a verification event. `ExampleTransmitter.build` puts its
endpoints behind one fixed bearer token and serves them as a Rack application next to the
application's own path. [`lib/example_transmitter/api.rb`](lib/example_transmitter/api.rb) is
`POST /logout`, which stands for whatever ends a session in a real application: it publishes the
event for the user and the session under an idempotency key, so that a request that is sent twice
is one SET.

The signing key is made when the application starts, so a receiver reads the keys again after a
restart; a real application reads its key from where it keeps its secrets. The drainer of the
outbox, which pushes what is published, is started and stopped around the server in
[`bin/transmitter`](bin/transmitter). Puma runs without workers: the streams and the outbox are
in the memory of one process.

`bundle exec rake test` runs the application with the receiver of easyssf as its receiver,
in-process: the receiver registers its stream, gets the verification event, and handles the
session revoked event of a logout once.
