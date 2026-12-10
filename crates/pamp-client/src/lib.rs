//! PAMP client library: storage, sync, device management.
//!
//! Depends on `pamp` for the wire-level types and key material.

pub use pamp as protocol;

/// Placeholder: the first real client milestone is the TUI.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
