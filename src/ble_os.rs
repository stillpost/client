//! The BLE bearer over the operating system's Bluetooth stack, with
//! btleplug in the central role (macOS, Linux and Windows alike).
//!
//! The draft's single GATT service has three characteristics: deposit
//! (write), fetch (notify) and acknowledgements (write and notify; the
//! write is pinned for -01, since -00 gives a central no way to
//! acknowledge). An envelope is cut into 182-byte chunks written to the
//! peer's deposit characteristic; its fetch notifications are appended
//! until they form one CBOR item; and a 33-byte acknowledgement (a status
//! byte and SHA-512/32 of the envelope) goes back on the ack
//! characteristic.
//!
//! Discovery is by the rotating hint (BLE draft, "Discovery"). Since
//! CoreBluetooth cannot advertise service data, the hint rides as a
//! second 128-bit service UUID (pinned for -01): an 8-byte fixed prefix
//! and the 8-byte hint.
//!
//! The peripheral role (serving the three characteristics) is the other
//! half, and it needs a platform GATT server: CoreBluetooth on macOS,
//! BlueZ on Linux. Until that lands, this adapter connects as a central
//! to peers that serve the service.

use btleplug::api::{
    Central, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter,
    ValueNotification, WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures::stream::BoxStream;
use futures::{FutureExt, StreamExt};
use uuid::Uuid;

use crate::ble::BleRadio;
use crate::client::{AccountId, Error, PeerDevice, Result, hex_encode};

/// The PAMP service and its three characteristics (BLE draft, Appendix A).
pub const SERVICE: Uuid = Uuid::from_u128(0x93a07ee6_9293_4150_9efd_0728585ad579);
pub const DEPOSIT: Uuid = Uuid::from_u128(0x1b158310_03e9_47d6_91db_f05e1c19ec06);
pub const FETCH: Uuid = Uuid::from_u128(0x0c51c5b4_91c1_4e1f_93be_a708816a3c2a);
pub const ACK: Uuid = Uuid::from_u128(0xcec85617_c00f_4b5d_9acb_13413c78cccf);

/// The fixed 8 bytes before the hint in its service UUID (pinned for
/// -01: the hint cannot ride in service data on macOS).
pub const HINT_PREFIX: [u8; 8] = *b"PAMPBLE1";

/// The advertisement UUID carrying `hint`.
pub fn hint_uuid(hint: &[u8; 8]) -> Uuid {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&HINT_PREFIX);
    b[8..].copy_from_slice(hint);
    Uuid::from_bytes(b)
}

/// The hint a service UUID carries, if it is one of ours.
pub fn uuid_hint(uuid: &Uuid) -> Option<[u8; 8]> {
    let b = uuid.as_bytes();
    if b[..8] != HINT_PREFIX {
        return None;
    }
    let mut h = [0u8; 8];
    h.copy_from_slice(&b[8..]);
    Some(h)
}

fn transport(e: impl std::fmt::Display) -> Error {
    Error::Transport(format!("BLE: {e}"))
}

/// The live link: one connected peer device and its characteristics.
struct Link {
    account: String,
    peripheral: Peripheral,
    deposit: Characteristic,
    ack: Characteristic,
}

/// A BLE radio over btleplug.
pub struct BtleplugRadio {
    adapter: Adapter,
    /// Advertisement hint windows per account (hex): refreshed by the
    /// caller from the BLE secrets it holds.
    hints: std::collections::BTreeMap<String, Vec<[u8; 8]>>,
    link: Option<Link>,
    notifications: Option<BoxStream<'static, ValueNotification>>,
    fetch_buf: Vec<Vec<u8>>,
    ack_buf: Vec<Vec<u8>>,
}

impl BtleplugRadio {
    /// The first Bluetooth adapter, scanning.
    pub fn open() -> Result<Self> {
        let manager = futures::executor::block_on(Manager::new()).map_err(transport)?;
        let adapter = futures::executor::block_on(manager.adapters())
            .map_err(transport)?
            .into_iter()
            .next()
            .ok_or_else(|| transport("no Bluetooth adapter"))?;
        futures::executor::block_on(adapter.start_scan(ScanFilter::default()))
            .map_err(transport)?;
        Ok(BtleplugRadio {
            adapter,
            hints: Default::default(),
            link: None,
            notifications: None,
            fetch_buf: Vec::new(),
            ack_buf: Vec::new(),
        })
    }

    /// The account of the connected peer, as hex, if a link is up.
    pub fn linked_account_hex(&self) -> Option<String> {
        self.link.as_ref().map(|l| l.account.clone())
    }

    /// Sets the hint windows per account (hex), so a peer is recognised.
    pub fn set_hints(&mut self, hints: std::collections::BTreeMap<String, Vec<[u8; 8]>>) {
        self.hints = hints;
    }

    fn wanted(&self, account: &AccountId) -> Vec<[u8; 8]> {
        self.hints
            .get(&hex_encode(account))
            .cloned()
            .unwrap_or_default()
    }

    /// A scanned peripheral advertising one of `wanted`'s hints.
    fn find(&self, wanted: &[[u8; 8]]) -> Option<Peripheral> {
        if wanted.is_empty() {
            return None;
        }
        let peripherals = futures::executor::block_on(self.adapter.peripherals()).ok()?;
        for p in peripherals {
            let Ok(Some(props)) = futures::executor::block_on(p.properties()) else {
                continue;
            };
            if props
                .services
                .iter()
                .filter_map(uuid_hint)
                .any(|h| wanted.contains(&h))
            {
                return Some(p);
            }
        }
        None
    }

    /// Connects to `account`, if it is in range: discovers the service,
    /// subscribes to fetch and acks, and keeps the link.
    fn connect(&mut self, account: &AccountId) -> Result<()> {
        let account_hex = hex_encode(account);
        if let Some(l) = &self.link {
            if l.account == account_hex
                && futures::executor::block_on(l.peripheral.is_connected()).unwrap_or(false)
            {
                return Ok(());
            }
        }
        let wanted = self.wanted(account);
        let peripheral = self
            .find(&wanted)
            .ok_or_else(|| transport("the peer is not in range"))?;
        futures::executor::block_on(peripheral.connect()).map_err(transport)?;
        futures::executor::block_on(peripheral.discover_services()).map_err(transport)?;
        let chars: Vec<Characteristic> = peripheral
            .characteristics()
            .into_iter()
            .filter(|c| c.service_uuid == SERVICE)
            .collect();
        let get = |u: Uuid| chars.iter().find(|c| c.uuid == u).cloned();
        let deposit =
            get(DEPOSIT).ok_or_else(|| transport("the peer serves no deposit characteristic"))?;
        let fetch =
            get(FETCH).ok_or_else(|| transport("the peer serves no fetch characteristic"))?;
        let ack = get(ACK).ok_or_else(|| transport("the peer serves no ack characteristic"))?;
        if !fetch.properties.contains(CharPropFlags::NOTIFY)
            || !ack.properties.contains(CharPropFlags::NOTIFY)
        {
            return Err(transport("the peer's characteristics do not notify"));
        }
        futures::executor::block_on(peripheral.subscribe(&fetch)).map_err(transport)?;
        futures::executor::block_on(peripheral.subscribe(&ack)).map_err(transport)?;
        let notifications =
            futures::executor::block_on(peripheral.notifications()).map_err(transport)?;
        self.notifications = Some(notifications);
        self.link = Some(Link {
            account: account_hex,
            peripheral,
            deposit,
            ack,
        });
        Ok(())
    }

    /// Takes the notifications that are ready, into the fetch and ack
    /// buffers by characteristic.
    fn pump(&mut self) {
        let mut ready = Vec::new();
        if let Some(stream) = self.notifications.as_mut() {
            while let Some(Some(n)) = stream.next().now_or_never() {
                ready.push(n);
            }
        }
        for n in ready {
            if n.uuid == FETCH {
                self.fetch_buf.push(n.value);
            } else if n.uuid == ACK {
                self.ack_buf.push(n.value);
            }
        }
    }
}

impl BleRadio for BtleplugRadio {
    fn present(&mut self, peer: &PeerDevice) -> bool {
        // The hint names the account, not the device (every device of an
        // account shares the BLE secret), so presence is the account's.
        let wanted = self.wanted(&peer.account);
        self.link
            .as_ref()
            .is_some_and(|l| l.account == hex_encode(&peer.account))
            || self.find(&wanted).is_some()
    }

    fn deposit(&mut self, peer: &PeerDevice, chunks: &[Vec<u8>]) -> Result<()> {
        self.connect(&peer.account)?;
        let link = self.link.as_ref().ok_or_else(|| transport("no link"))?;
        for chunk in chunks {
            futures::executor::block_on(link.peripheral.write(
                &link.deposit,
                chunk,
                WriteType::WithResponse,
            ))
            .map_err(transport)?;
        }
        Ok(())
    }

    fn fetch(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        self.pump();
        Ok(std::mem::take(&mut self.fetch_buf))
    }

    fn acknowledge(&mut self, _peer: &PeerDevice, status: u8, digest: &[u8; 32]) -> Result<()> {
        let link = self.link.as_ref().ok_or_else(|| transport("no link"))?;
        let mut ack = vec![status];
        ack.extend_from_slice(digest);
        futures::executor::block_on(link.peripheral.write(
            &link.ack,
            &ack,
            WriteType::WithResponse,
        ))
        .map_err(transport)?;
        Ok(())
    }

    fn acks(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        self.pump();
        Ok(std::mem::take(&mut self.ack_buf))
    }

    fn hints(&mut self) -> Vec<[u8; 8]> {
        let peripherals =
            futures::executor::block_on(self.adapter.peripherals()).unwrap_or_default();
        let mut out = Vec::new();
        for p in peripherals {
            let Ok(Some(props)) = futures::executor::block_on(p.properties()) else {
                continue;
            };
            for h in props.services.iter().filter_map(uuid_hint) {
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hint_round_trips_through_its_service_uuid() {
        let hint = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let u = hint_uuid(&hint);
        assert_eq!(uuid_hint(&u), Some(hint));
        // Another service UUID is not a hint.
        assert_eq!(uuid_hint(&SERVICE), None);
        // The fixed prefix is what a scanner filters on.
        assert_eq!(&u.as_bytes()[..8], &HINT_PREFIX);
    }
}
