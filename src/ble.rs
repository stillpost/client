//! The BLE bearer (BLE draft): two devices in the same room, no
//! network, no home.
//!
//! What this module implements:
//!
//! - **The frame.** 182 bytes, no matter what the link negotiates
//!   ("A client MUST NOT assume a larger MTU"). An envelope is cut
//!   into 182-byte chunks with no header, and the receiver appends
//!   chunks until the bytes form one complete CBOR item.
//! - **Discovery.** Each account holds a random 32-byte BLE secret,
//!   kept in the sync blob and given to each contact as content type
//!   25 when the contact is added (pinned for -01). The advertisement
//!   carries the PAMP service UUID and an 8-byte hint that rotates
//!   every 15 minutes; a scanner checks the previous and next windows
//!   too.
//! - **The queue.** An envelope for a peer not in range is stored for
//!   that peer, with a TTL of 7 days, and delivered when the peer's
//!   hint appears. Acks are 33 bytes: one status byte (0 accepted,
//!   1 refused) and the first 32 bytes of SHA-512 over the envelope,
//!   unsigned; they only let the sender drop the envelope from its
//!   queue. A dropped connection re-sends whole, and the replay rules
//!   of the core document discard the duplicate.
//! - **Shaping.** Reduced: envelopes are padded to their class before
//!   chunking (the sealing does that), deposits batch for up to 30
//!   seconds, and a typing indicator goes out at most once per 30
//!   seconds ("MUST NOT send a typing indicator more often than once
//!   per 30 seconds").
//!
//! The radio itself is the [`BleRadio`] trait: the OS GATT adapters
//! (CoreBluetooth on macOS, BlueZ on Linux) are hardware bindings that
//! serve the same three characteristics. The engines and framing here
//! are the part the draft fixes, and they are what the tests run.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha512};

use crate::client::{
    AccountId, Client, Error, PeerDevice, Result, hex_decode, hex_encode, now_secs,
};

/// The fixed 8 bytes before the rotating hint in its advertisement service
/// UUID (pinned for -01: CoreBluetooth cannot advertise service data).
pub const HINT_PREFIX: [u8; 8] = *b"PAMPBLE1";

/// The frame (BLE draft, "Frame and MTU"): 182 bytes.
pub const FRAME: usize = pamp::fragment::BLE_FRAME;

/// How long an envelope waits for a peer in range (Appendix A: 7 days).
pub const QUEUE_TTL_SECS: u64 = 7 * 86_400;

/// The minimum interval between typing indicators (Appendix A: 30 s).
pub const TYPING_MIN_SECS: u64 = 30;

/// Deposits batch for up to this long (BLE draft, "Shaping").
pub const BATCH_SECS: u64 = 30;

/// The BLE bearer's capabilities (BLE draft, "Capabilities").
pub fn ble_caps() -> pamp::BearerCapabilities {
    pamp::BearerCapabilities {
        max_frame: FRAME as u64,
        resume: false,
        push: false,
        rekey_messages: 8,
        shaping_level: pamp::relay::shaping_level::REDUCED,
        rekey_days: Some(7),
    }
}

/// One side of a BLE link, as the engine sees it: the three GATT
/// characteristics of the draft's single service. A real adapter maps
/// `deposit` to a write on the peer's deposit characteristic, `fetch`
/// to notifications on its fetch characteristic, and the two ack calls
/// to notifications on the acknowledgement characteristic.
pub trait BleRadio {
    /// Whether `peer` is in range (its advertisement recognised, or a
    /// link already up).
    fn present(&mut self, peer: &PeerDevice) -> bool;
    /// Writes envelope chunks to the peer's deposit characteristic.
    fn deposit(&mut self, peer: &PeerDevice, chunks: &[Vec<u8>]) -> Result<()>;
    /// The chunks the peer has written to this device's deposit
    /// characteristic.
    fn fetch(&mut self, peer: &PeerDevice) -> Result<Vec<Vec<u8>>>;
    /// Sends the 33-byte acknowledgement for an envelope.
    fn acknowledge(&mut self, peer: &PeerDevice, status: u8, digest: &[u8; 32]) -> Result<()>;
    /// The acknowledgements the peer has sent.
    fn acks(&mut self, peer: &PeerDevice) -> Result<Vec<Vec<u8>>>;
    /// The advertisement hints currently in range, as a scanner sees
    /// them.
    fn hints(&mut self) -> Vec<[u8; 8]>;
}

impl Client {
    /// This account's BLE secret, created on first use (BLE draft,
    /// "Discovery"): a random 32-byte value whose rotating hints let
    /// contacts recognise this device's advertisements.
    pub fn ble_secret(&mut self) -> Result<[u8; 32]> {
        if let Some(hex) = &self.ble_secret {
            let b = hex_decode(hex)?;
            return b
                .try_into()
                .map_err(|_| Error::Crypto("BLE secret size".into()));
        }
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        self.ble_secret = Some(hex_encode(&secret));
        self.save()?;
        Ok(secret)
    }

    /// The hint windows (current, previous, next) of a contact's secret,
    /// for a scanner: `None` when no secret is held for it.
    pub fn ble_hint_windows(&self, account_hex: &str) -> Option<[[u8; 8]; 3]> {
        let secret: [u8; 32] = hex_decode(self.peer_ble_secrets.get(account_hex)?)
            .ok()?
            .try_into()
            .ok()?;
        Some(pamp::fragment::ble_hint_windows(&secret, now_secs()))
    }

    /// This device's advertisement hint for the current window (BLE
    /// draft, "Discovery").
    pub fn ble_hint(&mut self) -> Result<[u8; 8]> {
        let secret = self.ble_secret()?;
        Ok(pamp::fragment::ble_hint(
            &secret,
            pamp::fragment::ble_window(now_secs()),
        ))
    }

    /// Which contacts the hints in range belong to: each contact's
    /// secret is checked against the current, previous and next hint
    /// windows, so clock skew at a boundary costs nothing.
    pub fn ble_recognise(&self, hints: &[[u8; 8]]) -> Vec<AccountId> {
        let now = now_secs();
        let mut out = Vec::new();
        for (account, hex) in &self.peer_ble_secrets {
            let Ok(secret) = hex_decode(hex) else {
                continue;
            };
            let Ok(secret): Result<[u8; 32]> = secret
                .try_into()
                .map_err(|_| Error::Crypto("BLE secret size".into()))
            else {
                continue;
            };
            let windows = pamp::fragment::ble_hint_windows(&secret, now);
            if windows.iter().any(|w| hints.contains(w)) {
                if let Ok(account) = hex_decode(account) {
                    if let Ok(account) = account.try_into() {
                        out.push(account);
                    }
                }
            }
        }
        out
    }

    fn secret_item(secret: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(pamp::cbor::encode(&pamp::cbor::Value::Map(vec![(
            pamp::cbor::Value::Uint(1),
            pamp::cbor::Value::Bytes(secret.to_vec()),
        )]))?)
    }

    /// Gives this account's BLE secret to every device of a contact
    /// (BLE draft, "Discovery"), sealed over each session as content
    /// type 25.
    pub fn send_bearer_secret(
        &mut self,
        account: &AccountId,
        transport: &dyn crate::transport::Transport,
    ) -> Result<()> {
        for d in self.peer_devices(account) {
            let cap = self.peer_device_capability(&d)?;
            self.send_bearer_secret_to(&d, transport, &cap)?;
        }
        Ok(())
    }

    /// The same, to one device.
    pub(crate) fn send_bearer_secret_to(
        &mut self,
        device: &PeerDevice,
        transport: &dyn crate::transport::Transport,
        capability: &[u8],
    ) -> Result<()> {
        let secret = self.ble_secret()?;
        let payload = Self::secret_item(&secret)?;
        self.send_with_device(device, 25, &payload, 0, transport, capability)?;
        Ok(())
    }

    /// Removes a contact: the name and the cached record go, and the
    /// account's BLE secret is drawn anew and given to the remaining
    /// contacts (BLE draft, "Discovery"). Sessions stay: dropping them
    /// is a separate act.
    pub fn remove_contact(
        &mut self,
        account: &AccountId,
        transport: &dyn crate::transport::Transport,
    ) -> Result<()> {
        use rand::RngCore;
        let hex = hex_encode(account);
        self.contacts.remove(&hex);
        self.contact_packs.remove(&hex);
        self.peer_ble_secrets.remove(&hex);
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        self.ble_secret = Some(hex_encode(&secret));
        for peer in self.peer_accounts() {
            if peer != *account {
                let _ = self.send_bearer_secret(&peer, transport);
            }
        }
        self.save()
    }

    /// Sends one item to every device of an account over BLE, sealed
    /// under the BLE cadence and addressed to the offline tokens.
    /// Devices in range get it at once; the rest is queued for their
    /// hint. `content_type` 13 (typing) is refused within the
    /// 30-second minimum interval.
    pub fn send_ble(
        &mut self,
        account: &AccountId,
        content_type: u64,
        payload: &[u8],
        radio: &mut dyn BleRadio,
    ) -> Result<usize> {
        if content_type == 13 {
            let now = now_secs();
            if now.saturating_sub(self.last_ble_typing) < TYPING_MIN_SECS {
                return Err(Error::Crypto(format!(
                    "BLE: a typing indicator goes out at most once per {TYPING_MIN_SECS} seconds"
                )));
            }
            self.last_ble_typing = now;
        }
        let mut queued = 0;
        for device in self.peer_devices(account) {
            let content = pamp::Content {
                content_type,
                payload: payload.to_vec(),
                ttl_seconds: 0,
                thread_id: 0,
                parent_id: 0,
                parent_author: None,
            };
            let envelope = self.seal_offline(&device, content, &ble_caps())?;
            let queue = self.ble_queue.entry(device.key()).or_default();
            // The whole envelope crosses the bearer (BLE draft, "Frame
            // and MTU": the receiver appends chunks until the bytes form
            // one complete CBOR item).
            queue.push((
                hex_encode(&envelope.mailbox_token),
                hex_encode(&envelope.encode()?),
                now_secs(),
            ));
            queued += 1;
        }
        if queued == 0 {
            return Err(Error::NotFound(
                "no device of this account to send to".into(),
            ));
        }
        self.save()?;
        self.ble_deliver(radio)?;
        Ok(queued)
    }

    /// Queues a first message over BLE to a contact whose record and
    /// contact code this client holds (BLE draft, "Device pairing and
    /// first messages": under the intro token of the recipient's first
    /// home, no capability checked). It goes when the device is in
    /// range.
    pub fn send_ble_first(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        text: &str,
        radio: &mut dyn BleRadio,
    ) -> Result<usize> {
        let firsts = self.first_message_offline(record, code, text)?;
        let n = firsts.len();
        for (device, envelope) in firsts {
            self.ble_queue.entry(device.key()).or_default().push((
                hex_encode(&envelope.mailbox_token),
                hex_encode(&envelope.encode()?),
                now_secs(),
            ));
        }
        self.save()?;
        self.ble_deliver(radio)?;
        Ok(n)
    }

    /// Sends a text over BLE (content type 1).
    pub fn send_ble_text(
        &mut self,
        account: &AccountId,
        text: &str,
        radio: &mut dyn BleRadio,
    ) -> Result<usize> {
        self.send_ble(account, 1, text.as_bytes(), radio)
    }

    /// Delivers what the queue holds for peers in range, dropping what
    /// the TTL has expired and what an ack covers. Returns how many
    /// envelopes left this device. Batching ("Shaping") is the
    /// caller's: an app calls this on its 30-second tick, or at once
    /// when a peer appears.
    pub fn ble_deliver(&mut self, radio: &mut dyn BleRadio) -> Result<usize> {
        let now = now_secs();
        let cutoff = now.saturating_sub(QUEUE_TTL_SECS);
        for queue in self.ble_queue.values_mut() {
            queue.retain(|(_, _, at)| *at >= cutoff);
        }
        let peers: Vec<PeerDevice> = self
            .ble_queue
            .keys()
            .filter_map(|k| PeerDevice::from_key(k).ok())
            .collect();
        let mut sent = 0;
        for peer in peers {
            if !radio.present(&peer) {
                continue;
            }
            let items = match self.ble_queue.get(&peer.key()) {
                Some(q) => q.clone(),
                None => continue,
            };
            for (_, envelope_hex, _) in items {
                let Ok(bytes) = hex_decode(&envelope_hex) else {
                    continue;
                };
                // The envelope is cut into 182-byte chunks with no
                // header (BLE draft, "Frame and MTU").
                let chunks = pamp::fragment::fragment_ble(&bytes);
                radio.deposit(&peer, &chunks)?;
                sent += 1;
            }
            // Acknowledgements: 33 bytes, one status byte and
            // SHA-512/32 of the envelope. Unsigned; they only let the
            // sender drop the envelope from its queue.
            let acks = radio.acks(&peer).unwrap_or_default();
            let queue = self.ble_queue.get_mut(&peer.key()).unwrap();
            for ack in acks {
                if ack.len() != 33 || ack[0] != 0 {
                    continue;
                }
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&ack[1..]);
                queue.retain(|(_, envelope_hex, _)| {
                    let Ok(body) = hex_decode(envelope_hex) else {
                        return true;
                    };
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&Sha512::digest(&body)[..32]);
                    h != digest
                });
            }
            if queue_empty(self, &peer.key()) {
                self.ble_queue.remove(&peer.key());
            }
        }
        self.save()?;
        Ok(sent)
    }

    /// Takes the chunks a peer has written and completes the envelopes
    /// in them (BLE draft, "Frame and MTU": the chunks carry no header
    /// and the receiver appends until the bytes form one complete CBOR
    /// item). Each envelope is acknowledged: 0 accepted, 1 refused.
    /// Returns the texts that arrived, as (peer account hex, text).
    pub fn ble_receive(
        &mut self,
        peer: &PeerDevice,
        radio: &mut dyn BleRadio,
    ) -> Result<Vec<(String, String)>> {
        let chunks = radio.fetch(peer)?;
        let mut out = Vec::new();
        for chunk in chunks {
            let buf = self.ble_rx.entry(peer.key()).or_default();
            buf.extend_from_slice(&chunk);
            // Self-delimiting: the bytes form one complete CBOR item or
            // they do not.
            let candidate = buf.clone();
            if pamp::Envelope::decode(&candidate).is_err() {
                continue;
            }
            let envelope = pamp::Envelope::decode(&candidate)?;
            self.ble_rx.remove(&peer.key());
            let digest: [u8; 32] = Sha512::digest(&candidate)[..32]
                .try_into()
                .map_err(|_| Error::Crypto("digest size".into()))?;
            // Routed by the envelope's token, not by who is on the link:
            // a first message under an intro token, or a session's.
            match self.take_offline_envelope(&envelope) {
                Ok((from, text)) => {
                    radio.acknowledge(peer, 0, &digest)?;
                    if let Some(text) = text {
                        out.push((hex_encode(&from.account), text));
                    }
                }
                Err(_) => {
                    // Not ours or not openable: still acknowledged as
                    // refused, so the sender drops it from its queue.
                    radio.acknowledge(peer, 1, &digest)?;
                }
            }
        }
        self.save()?;
        Ok(out)
    }
}

fn queue_empty(client: &Client, key: &str) -> bool {
    client.ble_queue.get(key).is_none_or(|q| q.is_empty())
}

/// A loopback radio for the tests and for two stacks in one process:
/// each side writes into the other's inboxes, and presence is an
/// advertised hint, as the draft's discovery would have it.
#[derive(Clone)]
pub struct BleLoopback {
    me: String,
    shared: Arc<Mutex<LoopShared>>,
}

#[derive(Default)]
struct LoopShared {
    /// Advertised hints, by advertising device key.
    advertising: HashMap<String, [u8; 8]>,
    /// Deposit-characteristic contents, by receiving device key.
    deposit: HashMap<String, Vec<Vec<u8>>>,
    /// Acknowledgements, by receiving device key.
    acks: HashMap<String, Vec<Vec<u8>>>,
}

impl BleLoopback {
    /// Two radios wired to each other, one per device key.
    pub fn pair(a: &str, b: &str) -> (BleLoopback, BleLoopback) {
        let shared = Arc::new(Mutex::new(LoopShared::default()));
        (
            BleLoopback {
                me: a.into(),
                shared: shared.clone(),
            },
            BleLoopback {
                me: b.into(),
                shared,
            },
        )
    }

    /// Advertises this side's current hint.
    pub fn advertise(&mut self, hint: [u8; 8]) {
        self.shared
            .lock()
            .unwrap()
            .advertising
            .insert(self.me.clone(), hint);
    }
}

impl BleRadio for BleLoopback {
    fn present(&mut self, peer: &PeerDevice) -> bool {
        self.shared
            .lock()
            .unwrap()
            .advertising
            .contains_key(&peer.key())
    }

    fn deposit(&mut self, peer: &PeerDevice, chunks: &[Vec<u8>]) -> Result<()> {
        let mut s = self.shared.lock().unwrap();
        let inbox = s.deposit.entry(peer.key()).or_default();
        inbox.extend(chunks.iter().cloned());
        Ok(())
    }

    fn fetch(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        // The loopback has one peer per side; the deposit characteristic
        // holds whatever it wrote.
        let mut s = self.shared.lock().unwrap();
        Ok(s.deposit.remove(&self.me).unwrap_or_default())
    }

    fn acknowledge(&mut self, peer: &PeerDevice, status: u8, digest: &[u8; 32]) -> Result<()> {
        let mut s = self.shared.lock().unwrap();
        let mut ack = vec![status];
        ack.extend_from_slice(digest);
        // The acknowledgement goes to the sender, so its inbox.
        s.acks.entry(peer.key()).or_default().push(ack);
        Ok(())
    }

    fn acks(&mut self, _peer: &PeerDevice) -> Result<Vec<Vec<u8>>> {
        let mut s = self.shared.lock().unwrap();
        Ok(s.acks.remove(&self.me).unwrap_or_default())
    }

    fn hints(&mut self) -> Vec<[u8; 8]> {
        let s = self.shared.lock().unwrap();
        s.advertising
            .values()
            .copied()
            .filter(|h| s.advertising.get(&self.me) != Some(h))
            .collect()
    }
}
