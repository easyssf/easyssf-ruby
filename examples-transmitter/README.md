# Transmitter examples

Applications that are SSF transmitters, with the experimental
[`easyssf-transmitter`](../easyssf-transmitter). The transmitter is a proof of concept and not
published, and so are these: each has a Gemfile of its own that takes the easyssf gems from this
repository. They run on Sinatra and Puma and keep their streams and their outbox in memory.

| | Port | |
|---|---|---|
| [`example-transmitter/`](example-transmitter) | 9000 | An application that is a transmitter and nothing else: it publishes a CAEP session revoked event when a session ends. |
| [`example-wise-transmitter/`](example-wise-transmitter) | 9005 | A trust domain authority that tells its relying parties what happens to its workloads, with the events of the OpenID WISE profile (draft). |

The SSF part of each is the method that makes the `Transmitter` from its settings, the line that
mounts `EasySsf::Transmitting.rack_app(endpoints)`, and the calls to `transmitter.publish`; the
rest is the application.

```sh
cd examples-transmitter/example-transmitter
bundle install
bundle exec bin/transmitter
bundle exec rake test         # in-process, no network
```

The receiver examples are in [`examples-receiver`](../examples-receiver). To see the two sides
together, start `example-transmitter` and point a receiver at it: its issuer is
`http://localhost:9000` and its one receiver has the token `example-receiver-token`.
