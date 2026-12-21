# easyssf-test

Test support for code that receives SETs: `EasySsf::Testing::TestTransmitter`, an in-process SSF
transmitter that signs SETs, serves its metadata and JWK Set, issues tokens and emulates stream
management and the poll endpoint through a Faraday adapter, without a socket; `eventually`,
`during` and `ManualClock` for time-dependent tests. Its token endpoint authenticates the client
with a secret, `private_key_jwt`, a client assertion or, served over TLS on a loopback port
(`start_tls`, `new_tls_identity`), a certificate.

See the [README of easyssf-ruby](https://github.com/easyssf/easyssf-ruby#readme).
