# Stillpost Rust Client Library

The Rust client library for Stillpost: a complete PAMP client as a
library, and the first non-GUI reference client for the Private
Asynchronous Messaging Protocol (PAMP).

PAMP is a clean break from the Stillpost Protocol 1.x line and cannot
interoperate with it. The protocol implementation is the
[`pamp`](https://crates.io/crates/pamp) crate; the specification is in
[`stillpost/protocol`](https://github.com/stillpost/protocol).

## What it is

`stillpost-client` is a client, not only a helper library. It carries
the client runtime a GUI or a terminal front end needs: identity and
device state, sessions, storage, sync, relay transport, calls, and QR
codes. A front end adds only its own platform pieces, such as Android
push notifications or a macOS menu bar.

The crate is PAMP-only. It does not implement SPT/1 or SPT/1.1.

## Layout

```
src/client.rs      runtime: hybrid identity, sessions, contacts, rooms,
                   messages, search, roster, locator, backup, sync
src/transport.rs   relay over HTTPS (deposit, fetch, ack, prekeys,
                   locator, push subscribe)
src/attachment.rs  chunked AES-256-GCM attachments
src/call.rs        call engine (WebRTC, Opus, SFrame)
src/sframe.rs      SFrame media encryption
src/qr.rs          mark-stamped QR renderer
src/ffi.rs         C ABI for native front ends
```

## Build

```
cargo build
cargo test
```

## Licence

Apache-2.0.
