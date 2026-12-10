# Security

## Status

PAMP and this client are early software. They have **not** had an
independent cryptographic or security review.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **private vulnerability
reporting** on this repository (Security tab → Report a vulnerability).

Include a description, the version or commit, and steps to reproduce. You
will get an acknowledgement within 7 days. We ask for 90 days before
public disclosure and will credit you unless you prefer not to be named.

## What is in scope

- The protocol crate: key schedule, ratchet, and (later) envelope sealing.
- The client library: storage, sync, device management.

## Out of scope

- Compromised endpoints.
- The specification — see
  [stillpost/pamp-spec](https://github.com/stillpost/pamp-spec).