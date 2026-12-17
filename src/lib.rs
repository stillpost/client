//! Stillpost client library for the Private Asynchronous Messaging
//! Protocol (PAMP).
//!
//! Carries PAMP storage, sync, and device management, plus SFrame media,
//! the call engine, the mark-stamped QR renderer, and the C ABI the native
//! clients link against.

pub use pamp as protocol;

pub mod attachment;
pub mod ble;
pub mod ble_gatt;
#[cfg(feature = "ble")]
pub mod ble_os;
#[cfg(all(target_os = "macos", feature = "ble-peripheral"))]
pub mod ble_peripheral;
pub mod call;
pub mod client;
pub mod devices;
pub mod envelopefile;
pub mod ffi;
pub mod hygiene;
pub mod keystore;
pub mod lora;
pub mod media;
pub mod pairing;
pub mod qr;
pub mod rnode;
pub mod room;
pub mod sframe;
pub mod transport;

pub use client::{
    Client, Config, Contact, HomeHealth, Identity, Lookup, OnionHop, PeerDevice, ProbeReport,
    RootAuthority, Session, ack_input,
};
pub use transport::{DepositAck, FetchResponse, FetchedEnvelope, HttpTransport, Transport};

/// The crate version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
