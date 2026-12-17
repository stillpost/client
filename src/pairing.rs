//! Pairing a second device into an account (core draft, "Pairing";
//! devices draft, "Joining").
//!
//! The -00 flow carries a key bundle from the existing device to the new
//! one through a pairing mailbox derived from the PSK, verified against
//! the commitment in the large code. It stops short of what the new
//! device needs to become one of the account's devices: the bundle
//! names no account and no root key, and nothing carries the new
//! device's keys back for the roster. This module completes the flow,
//! pinned for -01, over the same mailbox and under keys derived from
//! the same `K_pair`:
//!
//! 1. **Offer** (existing device): the -00 steps 1 to 4. The pairing
//!    mailbox is created at the existing device's first home and
//!    `cap_pair` is registered for both deposit and collection, so the
//!    new device can fetch and deposit with it.
//! 2. **Join** (new device): steps 5 and 6, then it makes its own device
//!    keys and deposits a *hello*, sealed under `K_hello =
//!    HKDF-Expand(K_pair, "pamp/pair/hello/1", 32)`: `{1: sig pk, 2: KEM
//!    pk, 3: device name, 4: SHA-512/32 of its device capability}`.
//! 3. **Accept** (existing device, holding the root authority): it adds
//!    the new device to the roster with a 30-day lease, re-publishes the
//!    locator record, binds the new device's capability to the intro
//!    mailboxes, and deposits a *grant*, sealed under `K_grant =
//!    HKDF-Expand(K_pair, "pamp/pair/grant/1", 32)`: `{1: root public
//!    key, 2: the new locator record, 3: intro secret, 4: [[record,
//!    contact code]] of the account's contacts, 5: homes, 6: sync
//!    secret}`. Then it deletes the pairing mailbox (step 9).
//! 4. **Finish** (new device): it verifies the record (signature, root
//!    key, account id, and that the roster lists its own keys), becomes
//!    a client of the account, and opens a session with every contact's
//!    devices through their intro mailboxes, so its contacts reach it
//!    too (per-device sessions).
//!
//! The roster is signed by the root authority when the caller holds it
//! (the devices draft's first path: the phrase derives the root key for
//! that one signature), and otherwise by this device under the signer
//! rules, the record then carrying the roster chain (locator field 15,
//! pinned for -01). The device-to-device session the draft runs with
//! the PSK is not in this pass: own devices meet by first contact.

use pamp::cbor::{MapReader, Value, decode, encode};
pub use pamp::pairing::PairingKeys;
use pamp::pairing::{KeyBundle, PairingPayload};
use rand::RngCore;
use sha2::{Digest, Sha512};

use crate::client::{Client, Config, Error, Identity, PeerDevice, Result, RootAuthority};
use crate::transport::{HttpTransport, Transport};

fn err(why: impl Into<String>) -> Error {
    Error::Pamp(why.into())
}

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let mut h = [0u8; 32];
    h.copy_from_slice(&Sha512::digest(cap)[..32]);
    h
}

fn k_pair(psk: &[u8; 32]) -> [u8; 64] {
    let salt = Sha512::new_with_prefix(b"pamp/pair/salt/1").finalize();
    pamp::hkdf_extract(&salt, psk)
}

fn subkey(psk: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pamp::hkdf_expand(&k_pair(psk), label, &mut out);
    out
}

fn seal(key: &[u8; 32], label: &[u8], value: &Value) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| err(e.to_string()))?;
    cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &encode(value)?,
                aad: label,
            },
        )
        .map_err(|_| err("pairing: encryption failed"))
}

fn open(key: &[u8; 32], label: &[u8], sealed: &[u8]) -> Option<Value> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
    let plain = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: sealed,
                aad: label,
            },
        )
        .ok()?;
    decode(&plain).ok()
}

const HELLO: &[u8] = b"pamp/pair/hello/1";
const GRANT: &[u8] = b"pamp/pair/grant/1";

/// The host a pairing code names when the account has no home (pinned
/// for -01): the bundle then travels over the bearer that carried the
/// code, an envelope file or a BLE link (envelope-file and BLE drafts,
/// "First contact" and "Device pairing").
pub const NO_HOST: &str = "-";

/// Where the pairing messages travel: the bundle, the new device's
/// hello and the grant, each sealed under a key from `K_pair` and
/// addressed by the pairing mailbox token.
pub trait PairChannel {
    /// Leaves one sealed item for the other device.
    fn put(&self, keys: &PairingKeys, body: Vec<u8>) -> Result<()>;
    /// The sealed items waiting on this channel.
    fn items(&self, keys: &PairingKeys) -> Result<Vec<Vec<u8>>>;
}

/// The pairing mailbox at a home, under `cap_pair` (core draft,
/// "Pairing flow").
pub struct HomeChannel(pub HttpTransport);

impl PairChannel for HomeChannel {
    fn put(&self, keys: &PairingKeys, body: Vec<u8>) -> Result<()> {
        let size_class = [256usize, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576]
            .iter()
            .position(|c| *c >= body.len())
            .ok_or_else(|| err("pairing: an item does not fit class 6"))?
            as u64;
        self.0.deposit(
            &pamp::DepositRequest {
                mailbox_token: keys.mbox,
                capability: None,
                envelope: pamp::Envelope {
                    mailbox_token: keys.mbox,
                    size_class,
                    time_class: 0,
                    body,
                },
            },
            &keys.cap,
        )?;
        Ok(())
    }

    fn items(&self, keys: &PairingKeys) -> Result<Vec<Vec<u8>>> {
        let resp = self.0.fetch(
            &pamp::FetchRequest {
                mailbox_token: keys.mbox,
                capability: None,
                from_counter: 0,
            },
            &keys.cap,
        )?;
        Ok(resp
            .envelopes
            .into_iter()
            .map(|f| f.envelope.body)
            .collect())
    }
}

/// Pairing with no home: the items are carried by hand. `put` collects
/// what this device sends ([`OfflineChannel::outgoing`]), `items` reads
/// what the other device's carrier delivered
/// ([`OfflineChannel::deliver`]). Envelope files and BLE links carry
/// them as envelopes under the pairing mailbox token
/// ([`OfflineChannel::to_file`], [`OfflineChannel::from_file`]).
#[derive(Default)]
pub struct OfflineChannel {
    inbox: std::sync::Mutex<Vec<Vec<u8>>>,
    outbox: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl OfflineChannel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hands this channel items the other device sent.
    pub fn deliver(&self, items: Vec<Vec<u8>>) {
        self.inbox.lock().unwrap().extend(items);
    }

    /// Takes the items this device has sent and not yet handed over.
    pub fn outgoing(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.outbox.lock().unwrap())
    }

    /// The outgoing items as an envelope file (envelope-file draft,
    /// "First contact": the pairing bundle can travel as an envelope
    /// file), each entry under the pairing mailbox token and padded to
    /// its class. Unsigned: no device of the account is known to the
    /// reader yet.
    pub fn to_file(&self, keys: &PairingKeys) -> Result<pamp::EnvelopeFile> {
        let mut entries = Vec::new();
        for body in self.outgoing() {
            let class = [256usize, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576]
                .iter()
                .position(|c| *c >= body.len())
                .ok_or_else(|| err("pairing: an item does not fit class 6"))?;
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            entries.push(pamp::EnvelopeEntry {
                mailbox_token: keys.mbox,
                size_class: class as u64,
                time_class: 0,
                body,
                nonce,
            });
        }
        Ok(pamp::EnvelopeFile {
            version: 1,
            entries,
            signature: Vec::new(),
        })
    }

    /// The outgoing items as encoded envelopes under the pairing mailbox
    /// token, for a BLE link (BLE draft, "Device pairing and first
    /// messages": the sealed bundle travels over a BLE connection).
    pub fn to_envelopes(&self, keys: &PairingKeys) -> Result<Vec<Vec<u8>>> {
        self.to_file(keys)?
            .entries
            .into_iter()
            .map(|e| {
                Ok(pamp::Envelope {
                    mailbox_token: e.mailbox_token,
                    size_class: e.size_class,
                    time_class: e.time_class,
                    body: e.body,
                }
                .encode()?)
            })
            .collect()
    }

    /// Takes encoded envelopes from a BLE link: those under the pairing
    /// mailbox token join this channel.
    pub fn from_envelopes(&self, keys: &PairingKeys, envelopes: &[Vec<u8>]) {
        self.deliver(
            envelopes
                .iter()
                .filter_map(|b| pamp::Envelope::decode(b).ok())
                .filter(|e| e.mailbox_token == keys.mbox)
                .map(|e| e.body)
                .collect(),
        );
    }

    /// Takes the entries of an envelope file addressed to the pairing
    /// mailbox token into this channel.
    pub fn from_file(&self, keys: &PairingKeys, file: &pamp::EnvelopeFile) {
        self.deliver(
            file.entries
                .iter()
                .filter(|e| e.mailbox_token == keys.mbox)
                .map(|e| e.body.clone())
                .collect(),
        );
    }
}

impl PairChannel for OfflineChannel {
    fn put(&self, _keys: &PairingKeys, body: Vec<u8>) -> Result<()> {
        self.outbox.lock().unwrap().push(body);
        Ok(())
    }

    fn items(&self, _keys: &PairingKeys) -> Result<Vec<Vec<u8>>> {
        Ok(self.inbox.lock().unwrap().clone())
    }
}

/// The pairing keys of a code's payload, so a carrier can address its
/// items.
pub fn pairing_keys(payload: &[u8]) -> Result<PairingKeys> {
    Ok(PairingKeys::derive(
        &PairingPayload::from_bytes(payload)?.psk,
    ))
}

/// A new device midway through pairing: its keys exist, the account is
/// not yet known. Kept by the caller between [`Client::pair_join`] and
/// [`PendingJoin::finish`].
pub struct PendingJoin {
    psk: [u8; 32],
    host: String,
    sig_seed: Vec<u8>,
    kem_seed: Vec<u8>,
    device_cap: [u8; 32],
    config: Config,
    /// The PSK session's intro KEM secret, encapsulated to the existing
    /// device's KEM key (core draft, "Pairing flow" step 7), and that
    /// device's id, so the session opens once the grant names the
    /// account.
    ss_intro: [u8; 64],
    existing_device: [u8; 16],
}

impl Client {
    /// Starts pairing a new device (core draft, "Pairing flow" steps 1 to
    /// 4): the key bundle sealed into a pairing mailbox at this account's
    /// first home. Returns the large code's payload, `commitment || psk
    /// || host`, which is a secret: show it only to the new device.
    pub fn pair_offer(&mut self) -> Result<Vec<u8>> {
        let host = self
            .primary_home()
            .ok_or_else(|| Error::NotFound("pairing needs a home".into()))?
            .to_string();
        let t = HttpTransport::new(host.clone());
        let dev = self.device_capability()?;
        let ch = HomeChannel(t);
        self.pair_offer_via(&ch, &host, Some(&dev))
    }

    /// [`Self::pair_offer`] over any channel. `host` is the code's host
    /// ([`NO_HOST`] when the account has no home). `dev` is this
    /// device's capability when the channel is a home's pairing mailbox,
    /// which it creates.
    pub fn pair_offer_via(
        &mut self,
        ch: &dyn PairChannel,
        host: &str,
        dev: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>> {
        let mut psk = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut psk);
        let keys = PairingKeys::derive(&psk);
        let record = self.my_locator_record()?;
        let kem = self.identity.device_kem_public()?;
        let mut capability = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut capability);
        let bundle = KeyBundle {
            kem_pk: pamp::HybridKemPk {
                pk_x: kem.x,
                pk_ml: kem.ml.clone(),
            },
            sig_pk: self.identity.device_sig_public()?.to_bytes(),
            intro_key: record.intro_key.clone(),
            capability,
            sync_secret: self.sync_secret()?,
        };
        if let Some(dev) = dev {
            let t = HttpTransport::new(host.to_string());
            t.capability_issue(&keys.mbox, 2, 0, &cap_hash(&keys.cap), dev)?;
            t.capability_issue(&keys.mbox, 1, 0, &cap_hash(&keys.cap), dev)?;
        }
        ch.put(&keys, pamp::pairing::seal_bundle(&bundle, &keys.bundle)?)?;
        self.pending_pair = Some(hex::encode(psk));
        self.save()?;
        Ok(PairingPayload {
            commitment: bundle.commitment()?,
            psk,
            host: host.as_bytes().to_vec(),
        }
        .to_bytes())
    }

    /// The new device's side (steps 5 and 6, then its hello): fetches and
    /// verifies the bundle, makes this device's keys and sends them to
    /// the existing device. `config` is the new device's store and name.
    pub fn pair_join(config: Config, payload: &[u8]) -> Result<PendingJoin> {
        let p = PairingPayload::from_bytes(payload)?;
        let host = String::from_utf8(p.host.clone()).map_err(|e| err(e.to_string()))?;
        if host == NO_HOST {
            return Err(err(
                "pairing: this code names no home; read the bundle from the file or link it came with",
            ));
        }
        let ch = HomeChannel(HttpTransport::new(host));
        Self::pair_join_via(config, payload, &ch)
    }

    /// [`Self::pair_join`] over any channel.
    pub fn pair_join_via(
        config: Config,
        payload: &[u8],
        ch: &dyn PairChannel,
    ) -> Result<PendingJoin> {
        let payload = PairingPayload::from_bytes(payload)?;
        let host = String::from_utf8(payload.host.clone()).map_err(|e| err(e.to_string()))?;
        let keys = PairingKeys::derive(&payload.psk);
        let items = ch.items(&keys)?;
        let bundle = items
            .iter()
            .find_map(|body| {
                pamp::pairing::open_bundle(body, &keys.bundle, &payload.commitment).ok()
            })
            .ok_or_else(|| {
                Error::Crypto("pairing: no bundle that matches the code's commitment".into())
            })?;
        // Step 7 begins here: encapsulate to the existing device's KEM
        // key from the bundle, so both devices can run the key schedule
        // with the PSK and this intro secret (both account identifiers
        // are the account's own). The existing device's id is fixed by
        // its two public keys.
        let bundle_kem = {
            let mut b = Vec::with_capacity(bundle.kem_pk.pk_x.len() + bundle.kem_pk.pk_ml.len());
            b.extend_from_slice(&bundle.kem_pk.pk_x);
            b.extend_from_slice(&bundle.kem_pk.pk_ml);
            pamp::crypto::KemPublicKey::from_bytes(&b)?
        };
        let bundle_sig = pamp::crypto::DeviceSigPublicKey::from_bytes(&bundle.sig_pk)?;
        let existing_device = pamp::crypto::device_id(&bundle_sig, &bundle_kem)?;
        let (ss_intro, ct) = pamp::crypto::kem_encapsulate(&bundle_kem)?;
        let (sig_sk, sig_pk) = pamp::crypto::device_sig_keygen()?;
        let (kem_sk, kem_pk) = pamp::crypto::kem_keygen()?;
        let mut device_cap = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut device_cap);
        let hello = Value::Map(vec![
            (Value::Uint(1), Value::Bytes(sig_pk.to_bytes())),
            (Value::Uint(2), Value::Bytes(kem_pk.to_bytes())),
            (Value::Uint(3), Value::Text(config.device_name.clone())),
            (Value::Uint(4), Value::Bytes(cap_hash(&device_cap).to_vec())),
            // 5: the hybrid KEM ciphertext for the PSK session (ct_x ||
            // ct_ml); -00 does not encode this field, pinned for -01.
            (Value::Uint(5), Value::Bytes(ct)),
        ]);
        ch.put(&keys, seal(&subkey(&payload.psk, HELLO), HELLO, &hello)?)?;
        Ok(PendingJoin {
            psk: payload.psk,
            host,
            sig_seed: sig_sk.to_seed(),
            kem_seed: kem_sk.to_seed(),
            device_cap,
            config,
            ss_intro,
            existing_device,
        })
    }

    /// The existing device's side of the join: reads the new device's
    /// hello, signs a roster that lists it (with the root authority),
    /// re-publishes this account's record, lets the new device fetch the
    /// intro mailboxes, and sends the grant. Returns the new device's id.
    pub fn pair_accept(
        &mut self,
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<[u8; 16]> {
        let host = self
            .primary_home()
            .ok_or_else(|| Error::NotFound("pairing needs a home".into()))?
            .to_string();
        let ch = HomeChannel(HttpTransport::new(host));
        self.pair_accept_via(authority, Some(transport), &ch)
    }

    /// [`Self::pair_accept`] over any channel. With a `transport`, the
    /// new record is published at the account's homes and the new
    /// device may fetch the intro mailboxes; an account with no home
    /// keeps the record locally until it has one.
    pub fn pair_accept_via(
        &mut self,
        authority: Option<&RootAuthority>,
        transport: Option<&dyn Transport>,
        ch: &dyn PairChannel,
    ) -> Result<[u8; 16]> {
        let psk: [u8; 32] = hex::decode(
            self.pending_pair
                .as_ref()
                .ok_or_else(|| Error::NotFound("no pairing in progress".into()))?,
        )
        .map_err(|e| err(e.to_string()))?
        .try_into()
        .map_err(|_| err("pairing: psk size"))?;
        let keys = PairingKeys::derive(&psk);
        let items = ch.items(&keys)?;
        let hello = items
            .iter()
            .find_map(|body| open(&subkey(&psk, HELLO), HELLO, body))
            .ok_or_else(|| {
                Error::NotFound("pairing: the new device has not answered yet".into())
            })?;
        let mut r = MapReader::new(&hello, "pairing hello")?;
        let sig_pk = pamp::crypto::DeviceSigPublicKey::from_bytes(r.bytes(1)?)?;
        let kem_pk = pamp::crypto::KemPublicKey::from_bytes(r.bytes(2)?)?;
        let _name = r.opt_text(3)?.unwrap_or_default().to_string();
        let dev_hash: [u8; 32] = r.fixed(4)?;
        let psk_ct = r.opt_bytes(5)?.map(<[u8]>::to_vec);
        r.finish()?;
        let device_id = pamp::crypto::device_id(&sig_pk, &kem_pk)?;
        let now = crate::client::now_secs();
        let entry = pamp::DeviceEntry {
            device_id,
            sig_pk: sig_pk.to_bytes(),
            kem_pk: pamp::HybridKemPk {
                pk_x: kem_pk.x,
                pk_ml: kem_pk.ml.clone(),
            },
            lease_start: now,
            lease_end: now + 30 * 86_400,
            role: 1,
            status: pamp::identity::device_status::ACTIVE,
        };
        self.add_own_device(entry)?;
        self.own_device_caps
            .insert(hex::encode(device_id), hex::encode(dev_hash));
        // The new roster, in a new record over the same homes.
        let current = self.my_locator_record()?;
        // Root-signed when the root authority is at hand; otherwise this
        // device signs the roster under the signer rules and the record
        // carries the chain back to the last root-signed roster.
        let record = match authority {
            Some(a) => self.locator_with_homes(a, current.version + 1, current.homes.clone())?,
            None => self.locator_by_device(current.version + 1, current.homes.clone())?,
        };
        // Step 7 on this side: the PSK session with the new device, from
        // the intro secret in its hello. The schedule takes the PSK as
        // `ss_psk`, and both account identifiers are this account's.
        if let Some(ct) = psk_ct {
            let sk = self.identity.device_kem_secret()?;
            if let Ok(ss_intro) = pamp::crypto::kem_decapsulate(&sk, &ct) {
                let new_dev = PeerDevice::new(self.account_id()?, device_id);
                self.open_session(&new_dev, &ss_intro, &psk)?;
            } else {
                self.log_protocol(
                    "pairing: the new device's KEM ciphertext does not open with this device's key"
                        .into(),
                );
            }
        }
        if let Some(transport) = transport {
            self.register_intro_mailbox(transport)?;
            self.publish_locator(transport)?;
            // The new device fetches the intro mailboxes with its own
            // capability, bound by this device's.
            let dev = self.device_capability()?;
            for home in &record.homes {
                let ht = HttpTransport::new(home.url.clone());
                ht.capability_issue(&home.intro_mailbox_token, 2, 0, &dev_hash, &dev)?;
            }
        }
        // The PSK session's reply path, so the new device can answer: its
        // mailbox registered, its capabilities issued, and the
        // announcement in the grant (field 7), since the new device has
        // not announced itself yet and cannot be deposited to.
        let new_dev = PeerDevice::new(self.account_id()?, device_id);
        let mut psk_announcement = Vec::new();
        if let Some(transport) = transport {
            if self.sessions.contains_key(&new_dev.key()) {
                self.register_session_mailbox(&new_dev, transport)?;
                let pairs = self.issue_home_caps(&new_dev, transport)?;
                let session = self
                    .sessions
                    .get(&new_dev.key())
                    .ok_or_else(|| Error::NotFound("no session".into()))?;
                let k_root: [u8; 64] = hex::decode(&session.k_root)
                    .map_err(|e| err(e.to_string()))?
                    .try_into()
                    .map_err(|_| err("pairing: root key size"))?;
                psk_announcement = pamp::EpochAnnouncement {
                    epoch: 0,
                    mailbox_key: pamp::mailbox_key_epoch0(&k_root),
                    homes: pairs,
                }
                .encode()?;
            }
        }
        let packs: Vec<Value> = self
            .contact_packs
            .values()
            // A pack cached from a received first message has no contact
            // code, and the new device needs one to reach the intro
            // mailbox: it meets those contacts when they write.
            .filter(|(_, code)| !code.is_empty())
            .filter_map(|(rec, code)| {
                Some(Value::Array(vec![
                    Value::Bytes(hex::decode(rec).ok()?),
                    Value::Bytes(hex::decode(code).ok()?),
                ]))
            })
            .collect();
        let grant = Value::Map(vec![
            (
                Value::Uint(1),
                Value::Bytes(self.identity.root_public()?.to_bytes()),
            ),
            (Value::Uint(2), Value::Bytes(record.encode()?)),
            (
                Value::Uint(3),
                Value::Bytes(
                    hex::decode(self.intro_secret.as_deref().unwrap_or_default())
                        .map_err(|e| err(e.to_string()))?,
                ),
            ),
            (Value::Uint(4), Value::Array(packs)),
            (
                Value::Uint(5),
                Value::Array(
                    self.homes()
                        .iter()
                        .map(|h| Value::Text(h.clone()))
                        .collect(),
                ),
            ),
            (Value::Uint(6), Value::Bytes(self.sync_secret()?.to_vec())),
            // 7: this device's epoch announcement for the PSK session
            // (-00 does not encode it; pinned for -01).
            (Value::Uint(7), Value::Bytes(psk_announcement)),
        ]);
        ch.put(&keys, seal(&subkey(&psk, GRANT), GRANT, &grant)?)?;
        self.pending_pair = None;
        self.save()?;
        Ok(device_id)
    }
}

impl PendingJoin {
    /// [`Self::finish`] if the existing device has accepted; otherwise
    /// the join back, to try again later.
    pub fn try_finish(self) -> Result<std::result::Result<Client, PendingJoin>> {
        let ch = HomeChannel(HttpTransport::new(self.host.clone()));
        self.try_finish_via(&ch)
    }

    /// [`Self::try_finish`] over any channel.
    pub fn try_finish_via(
        self,
        ch: &dyn PairChannel,
    ) -> Result<std::result::Result<Client, PendingJoin>> {
        let keys = PairingKeys::derive(&self.psk);
        let granted = ch
            .items(&keys)?
            .iter()
            .any(|body| open(&subkey(&self.psk, GRANT), GRANT, body).is_some());
        if granted {
            Ok(Ok(self.finish_via(ch)?))
        } else {
            Ok(Err(self))
        }
    }

    /// The pairing keys, so a carrier can address this join's items.
    pub fn keys(&self) -> PairingKeys {
        PairingKeys::derive(&self.psk)
    }

    /// The new device's last step: reads the grant, verifies the record
    /// lists this device under the account's root, becomes a client of
    /// the account, and opens sessions with every contact's devices.
    pub fn finish(self) -> Result<Client> {
        let ch = HomeChannel(HttpTransport::new(self.host.clone()));
        self.finish_via(&ch)
    }

    /// [`Self::finish`] over any channel.
    pub fn finish_via(self, ch: &dyn PairChannel) -> Result<Client> {
        let keys = PairingKeys::derive(&self.psk);
        let items = ch.items(&keys)?;
        let grant = items
            .iter()
            .find_map(|body| open(&subkey(&self.psk, GRANT), GRANT, body))
            .ok_or_else(|| {
                Error::NotFound("pairing: the existing device has not accepted yet".into())
            })?;
        let mut r = MapReader::new(&grant, "pairing grant")?;
        let root_pk = pamp::crypto::RootPublicKey::from_bytes(r.bytes(1)?)?;
        let record = pamp::LocatorRecord::decode(r.bytes(2)?)?;
        let intro_secret = r.bytes(3)?.to_vec();
        let mut packs = Vec::new();
        for p in r.array(4)? {
            match p {
                Value::Array(pair) => match pair.as_slice() {
                    [Value::Bytes(rec), Value::Bytes(code)] => {
                        packs.push((rec.clone(), code.clone()))
                    }
                    _ => return Err(err("pairing: a malformed contact pack")),
                },
                _ => return Err(err("pairing: a malformed contact pack")),
            }
        }
        let mut homes = Vec::new();
        for h in r.array(5)? {
            match h {
                Value::Text(u) => homes.push(u.clone()),
                _ => return Err(err("pairing: a malformed home")),
            }
        }
        let sync_secret: [u8; 32] = r.fixed(6)?;
        let psk_announcement = r.opt_bytes(7)?.map(<[u8]>::to_vec);
        r.finish()?;

        let sig_sk = pamp::crypto::DeviceSigSecretKey::from_seed(&self.sig_seed)?;
        let kem_sk = pamp::crypto::KemSecretKey::from_seed(&self.kem_seed)?;
        let identity = Identity::from_keys(&self.config.device_name, &root_pk, &sig_sk, &kem_sk)?;
        // The record must be this account's, verify, and list this
        // device's own keys as active.
        if record.root_pk != root_pk.to_bytes() || record.account_id != identity.account_bytes()? {
            return Err(Error::Crypto(
                "pairing: the grant names another account".into(),
            ));
        }
        record
            .verify_signature(crate::client::now_secs())
            .map_err(|e| Error::Crypto(format!("pairing: the record does not verify: {e}")))?;
        let me = identity.device_bytes()?;
        let mine = sig_sk.public().to_bytes();
        if !record.roster.devices.iter().any(|d| {
            d.device_id == me
                && d.sig_pk == mine
                && d.status == pamp::identity::device_status::ACTIVE
        }) {
            return Err(Error::Crypto(
                "pairing: the roster does not list this device".into(),
            ));
        }
        let mut config = self.config.clone();
        config.homes = homes;
        let mut client = Client::from_pairing(
            config,
            identity,
            &record,
            &intro_secret,
            self.device_cap,
            sync_secret,
        )?;
        // The PSK session with the existing device (step 7), now that
        // the account is known: both account identifiers are the
        // account's own, and the PSK is `ss_psk`.
        let existing = PeerDevice::new(client.account_id()?, self.existing_device);
        client.open_session(&existing, &self.ss_intro, &self.psk)?;
        // The existing device's announcement for the PSK session came in
        // the grant: its mailbox is where this device replies.
        if let Some(bytes) = psk_announcement {
            if let Ok(ann) = pamp::EpochAnnouncement::decode(&bytes) {
                client.apply_peer_announcement(&existing, &ann);
            }
        }
        // This account's other devices get a session with this one, by
        // the same first contact a contact uses (own record, own code),
        // so sent transcripts can flow between them. The existing
        // device has its session already and is skipped.
        if let Some(home) = client.primary_home().map(str::to_string) {
            let ht = HttpTransport::new(home);
            let own_code = client.contact_code()?;
            client.open_device_sessions(&record, &own_code, None, &ht)?;
            client.announce_session(&existing, &ht)?;
        }
        // Every contact's devices get a session with this device.
        for (rec, code) in packs {
            let rec = pamp::LocatorRecord::decode(&rec)?;
            let code: [u8; 64] = code
                .as_slice()
                .try_into()
                .map_err(|_| err("pairing: a contact code is 64 bytes"))?;
            let code = pamp::ContactCode::from_bytes(&code);
            client.contact_packs.insert(
                hex::encode(rec.account_id),
                (hex::encode(rec.encode()?), hex::encode(code.to_bytes())),
            );
            if let Some(home) = client.primary_home().map(str::to_string) {
                let ht = HttpTransport::new(home);
                client.open_device_sessions(&rec, &code, None, &ht)?;
            }
        }
        client.save()?;
        Ok(client)
    }
}
