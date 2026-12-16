# easyssf-test

Test support for code that receives SETs: `EasySsf::Testing::TestTransmitter`, an in-process SSF
transmitter that signs SETs, serves its metadata and JWK Set, issues tokens and emulates stream
management and the poll endpoint through a Faraday adapter, without a socket; `eventually`,
`during` and `ManualClock` for time-dependent tests.

See the [README of easyssf-ruby](https://github.com/easyssf/easyssf-ruby#readme).
