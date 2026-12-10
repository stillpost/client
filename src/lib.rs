//! Stillpost client library for the Private Asynchronous Messaging
//! Protocol (PAMP).
//!
//! Carries PAMP storage, sync, and device management, plus SFrame media,
//! the call engine, the mark-stamped QR renderer, and the C ABI the native
//! clients link against.

pub use pamp as protocol;

pub mod client;
pub mod call;
pub mod ffi;
pub mod qr;
pub mod sframe;

/// The crate version.
pub use client::{Client, Config, Identity, Session};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
