# stillpost/client

Shared client library and first clients for the **Private Asynchronous
Messaging Protocol** (PAMP).

PAMP is a clean break from the Stillpost Protocol 1.x line and cannot
interoperate with it. The protocol specification lives in
[`stillpost/pamp-spec`](https://github.com/stillpost/pamp-spec).

## Layout

```
crates/pamp-protocol/   no-I/O, no-async protocol core (types, key schedule, ratchet)
crates/pamp-client/      client library (storage, sync, device management)
tui/                    terminal client (ratatui)
```

The protocol crate is the part that can be tested against the test
vectors without a runtime. It MUST NOT gain I/O or async.

## Status

Early. The key schedule is implemented and matches the vectors in
`pamp-spec/testvectors/`. Everything else is a skeleton. No
implementation milestone is complete yet.

## Build

```
cargo build
cargo test
```

## Licence

Apache-2.0.