# example-scim-provisioning

Mirrors the users of a SCIM service provider into a local directory from the SCIM Events
([RFC 9967](https://www.rfc-editor.org/rfc/rfc9967)) the provider transmits as SETs. It is the Ruby
counterpart of `example-scim-provisioning` of the Java library and `examples/scim-provisioning` of
the Go port: same port (8083), same endpoints, same handler and directory. It runs without Keycloak
and without any other identity provider, because it brings a demo SCIM service provider of its own.

| | |
|---|---|
| `GET /users`, `GET /users/{id}` | the mirrored directory |
| `GET /health` | the health of the receiver: its stream and its poller |
| `/demo/scim/...` | the demo SCIM service provider, see below |

## What it shows

- [`lib/scim_provisioning/scim_provisioning_handler.rb`](lib/scim_provisioning/scim_provisioning_handler.rb): `ScimProvisioningHandler`,
  a subclass of `EasySsf::ScimHandler` with one method per operation (`on_create`, `on_patch`,
  `on_put`, `on_delete`, `on_activate`, `on_deactivate`, `on_feed_add`, `on_feed_remove`).
  `EasySsf.scim_handler(handler)` turns it into a handler of the receiver. It defines
  `on_scim_event` as well, to drop events that are not about `Users` before they are dispatched.
- [`lib/scim_provisioning/user_directory.rb`](lib/scim_provisioning/user_directory.rb) and
  [`user.rb`](lib/scim_provisioning/user.rb): the in-memory `UserDirectory` and the `User` it holds.
  A real application would have its user table here.
- [`lib/scim_provisioning/config.rb`](lib/scim_provisioning/config.rb): `Config.receiver_config`,
  the receiver configuration: POLL delivery every two seconds from a stream the receiver registers
  itself, with the SCIM event types it asks for.
- [`lib/scim_provisioning.rb`](lib/scim_provisioning.rb): `ScimProvisioning.build` assembles the
  receiver and the Rack application: `EasySsf::Rack.health_app(receiver)` at `/health` and the
  Sinatra application of [`api.rb`](lib/scim_provisioning/api.rb) for the rest. There is no push
  endpoint, the receiver polls.
- [`lib/scim_provisioning/demo_scim_provider.rb`](lib/scim_provisioning/demo_scim_provider.rb):
  `DemoScimProvider`, the demo SCIM service provider. It sits on the
  `EasySsf::Testing::TestTransmitter` of `easyssf-test`, which signs its SETs and queues them for
  the receiver. See [below](#how-the-demo-provider-reaches-the-receiver).

`full` events carry the resource (or the PatchOp) as `data` and are applied to the directory.
`notice` events only name the attributes that changed. An application would then GET the resource
from the service provider; the example has no such provider to ask and logs the event.

## Run it

Ruby 3.3 or later.

```sh
cd examples-receiver/example-scim-provisioning
bundle install
bundle exec bin/scim-provisioning                 # plays the life of two users
bundle exec bin/scim-provisioning --no-autoplay   # starts with an empty directory
```

`--listen host:port` changes the address (default `localhost:8083`, `:8083` for all interfaces),
`LOG_LEVEL=debug` adds what the receiver does with every SET.

On startup the receiver registers its stream at the demo transmitter. With autoplay the demo
provider then creates Alice and Bob, patches Alice, replaces Bob, reports a change of Alice as a
notice, deactivates Alice and deletes Bob, one SET every four seconds. The receiver polls every two
seconds. The log shows each SET decoded and, after the next poll, what the handler did with it
(shortened here, without the timestamps):

```
Created SSF stream stream=3fa91d3f391e21ad90e9868dae0aa555 delivery=urn:ietf:rfc:8936 endpoint=https://transmitter.example/realms/test/ssf/poll events=["ScimFeedAdd", …, "ScimProvDeactivate"] audience=["receiver/3fa91d3f391e21ad90e9868dae0aa555"]
The receiver registered its stream, the demo SCIM service provider starts

### Alice is created at the service provider and joins the feed: feed:add and prov:create:full in one SET, with her representation as data
Transmitted SET 310ea6f4ef594d8d268938b62ddfaa29 with [ScimFeedAdd, ScimProvCreateFull] for /Users/2b2f880af6674ac284bae9381673d462:
{
  "iss": "https://transmitter.example/realms/test",
  "jti": "310ea6f4ef594d8d268938b62ddfaa29",
  "iat": 1797445544,
  "aud": [ "receiver/3fa91d3f391e21ad90e9868dae0aa555" ],
  "events": { "urn:ietf:params:scim:event:feed:add": {}, "urn:ietf:params:scim:event:prov:create:full": { … } },
  "sub_id": { "format": "scim", "uri": "/Users/2b2f880af6674ac284bae9381673d462", "externalId": "alice" },
  "txn": "23776a42ab590e035694cdda1eb47a4c"
}
ScimFeedAdd: /Users/2b2f880af6674ac284bae9381673d462 joined the feed
ScimProvCreateFull: created User[id=2b2f880af6674ac284bae9381673d462, externalId=alice, userName=alice, displayName=Alice Adams, emails=[alice@example.com], active=true, version=1]
…
ScimProvPatchFull: patched User[…, displayName=Alice Baker, emails=[alice@example.com, alice.baker@home.example], active=true, version=2]
ScimProvPatchNotice: /Users/2b2f880af6674ac284bae9381673d462 modified, changed ["phoneNumbers"]; a notice event has no data, the application would GET the resource from the SCIM service provider
ScimProvDeactivate: deactivated User[…, active=false, version=2]
The demo SCIM service provider is done, GET /users shows the result once the receiver has polled, GET /demo/scim/events the SETs
ScimProvDelete: deleted User[id=c3a6e1f0b2d94f0e9a7c5d8b6e4f2a10, externalId=bob, userName=robert, …]
```

After half a minute `curl -s localhost:8083/users` shows Alice, inactive, and no Bob.

## Walk through it yourself

The demo service provider is a tiny stand-in for the `/Users` endpoint of a SCIM server. Every
request to it transmits the SCIM Event about the change, and every response is the SET that was
transmitted, as the compact JWT (`set`) and its decoded `claims`. The receiver mirrors the change
on its next poll, at most two seconds later, so the commands below wait three seconds before they
read `/users`. Start with `--no-autoplay` for an empty directory. The commands use `jq`.

```sh
APP=localhost:8083

# create: feed:add and prov:create:full in one SET; the id is the last segment of the subject's uri
ID=$(curl -s -X POST $APP/demo/scim/Users -H 'Content-Type: application/json' \
  -d '{"userName": "carol", "externalId": "carol", "name": {"givenName": "Carol", "familyName": "Clark"}, "emails": [{"type": "work", "value": "carol@example.com"}]}' \
  | jq -r '.claims.sub_id.uri | split("/") | last')
sleep 3; curl -s $APP/users | jq        # carol, displayName "Carol Clark", version "1"

# patch: prov:patch:full carries the PatchOp
curl -s -X PATCH $APP/demo/scim/Users/$ID -H 'Content-Type: application/json' \
  -d '{"Operations": [{"op": "replace", "path": "displayName", "value": "Carol Davis"}]}' | jq .claims.events
sleep 3; curl -s $APP/users/$ID | jq    # displayName "Carol Davis", version "2"

# a notice: prov:patch:notice names the attribute and carries no data, the directory stays as it is
curl -s -X PATCH "$APP/demo/scim/Users/$ID?mode=notice" -H 'Content-Type: application/json' \
  -d '{"Operations": [{"op": "replace", "path": "phoneNumbers", "value": []}]}' | jq .claims.events
sleep 3; curl -s $APP/users/$ID | jq

# deactivate (and /activate): events without payload
curl -s -X POST $APP/demo/scim/Users/$ID/deactivate | jq .claims.events
sleep 3; curl -s $APP/users/$ID | jq    # active false

# delete: prov:delete
curl -s -X DELETE $APP/demo/scim/Users/$ID | jq .claims.events
sleep 3; curl -s -o /dev/null -w '%{http_code}\n' $APP/users/$ID    # 404
curl -s $APP/users | jq        # []

curl -s $APP/demo/scim/events | jq '.[].claims'   # the SETs transmitted so far
curl -s $APP/health | jq                          # the receiver: healthy, the stream registered, the last poll
```

`PUT $APP/demo/scim/Users/$ID` with a new representation replaces the user (`prov:put:full`).
[`example-scim-provisioning.http`](example-scim-provisioning.http) runs the life of a user through
these requests with the HTTP client of IntelliJ IDEA and checks the directory after each step.

Leave the receiver a poll between two changes of the same user, as the commands above do. A poll
response is a JSON object of SETs by `jti` and has no order; the receiver handles the SETs of one
response in the order of their `jti`. Two changes made within the same two seconds can therefore
be applied in the wrong order.

## How the demo provider reaches the receiver

As in the Java and Go examples, the transmitter is the in-process `TestTransmitter` of the test
library, here `EasySsf::Testing::TestTransmitter` of `easyssf-test`. That gem is therefore a
runtime dependency of the example. No HTTP request leaves the process and the application does not
call itself.

- `bin/scim-provisioning` creates the transmitter first, because the receiver needs its issuer
  (`https://transmitter.example/realms/test`). No server answers at that address: the receiver gets
  `transmitter.client` as its `http_client`, a `Faraday::Connection` whose adapter hands every
  request for that host to the transmitter object.
- The receiver is configured with `delivery-method: poll` and `stream.management: receiver`. On
  start it resolves the metadata of the transmitter, authenticates with its access token
  (`transmitter-access-token`), registers a POLL stream for the eleven SCIM event types
  (`Created SSF stream …`) and polls it every two seconds, one second after the start for the
  first time. This is what it does with a real transmitter too.
- The transmitter assigns the audience of the stream. `DemoScimProvider` reads it from
  `transmitter.streams`, builds the claims of the SET with `set_claims_with_payload`, signs them
  with `sign_set` and hands the SET to `queue_set`. The receiver gets it with its next poll,
  verifies it against the JWK Set of the transmitter and acknowledges it with the poll after.
- Until the stream is registered there is no audience to address a SET to. The demo API answers
  `503` then, and the scripted demo waits for the stream before its first step. The stream is
  registered within milliseconds of the start, usually before the server accepts requests, so the
  `503` is rarely seen.
- Puma runs in single mode. The directory, the transmitter and the receiver live in one process,
  and `bin/scim-provisioning` starts the receiver before the server and closes it after
  (`receiver.run { ... }`).

Against a real SCIM service provider the receiver configuration in `config.rb` is all that
changes: its issuer, an access token or `oauth2` client credentials for stream management, and
the delivery method the provider offers. `http_client` is then left out, and the handler and the
directory stay as they are.

## Tests

```sh
bundle exec rake test
```

In-process, no port and no network. Both test files run the application against a
`TestTransmitter` with a receiver that polls every 50 milliseconds, and wait for the directory with
`EasySsf::Testing.eventually`. `test/test_application.rb` queues the life of a user at the
transmitter, without the demo. `test/test_demo_provider.rb` drives the demo provider through its
API with rack-test and plays the scripted demo.
