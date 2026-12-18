//! The Stillpost client runtime.
//!
//! This is the non-GUI client a front end embeds. It owns the identity,
//! the session state, the local store, and the sealed envelopes. A front
//! end adds only platform pieces: menus, windows, notifications, and the
//! microphone and speaker.
//!
//! The runtime is PAMP-only. It does not implement SPT/1 or SPT/1.1.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
pub use pamp::AccountId;
use pamp::crypto::RootPublicKey;
use pamp::{
    DepositRequest, Envelope, FetchRequest, KeySchedule, RecipientId, key_schedule,
    mailbox_key_epoch0, mailbox_token as session_token,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::transport::{DepositAck, Transport};

/// A client error.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    Pamp(String),
    Crypto(String),
    NotFound(String),
    Transport(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Json(e) => write!(f, "json: {e}"),
            Error::Pamp(e) => write!(f, "pamp: {e}"),
            Error::Crypto(e) => write!(f, "crypto: {e}"),
            Error::NotFound(e) => write!(f, "not found: {e}"),
            Error::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e)
    }
}

impl From<pamp::Error> for Error {
    fn from(e: pamp::Error) -> Self {
        Error::Pamp(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Client configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// Homes to seed a new account with, in order. An account starts
    /// with whatever homes its user gives it, none by default; after
    /// setup the account's own list (`Client::homes`) is what counts,
    /// and it lives in the store.
    pub homes: Vec<String>,
    /// Directory for the client store.
    pub storage: PathBuf,
    /// Human-readable name for this device.
    pub device_name: String,
    /// Keep the device key seeds in the platform credential store
    /// (Keychain, Credential Manager, Secret Service) instead of the
    /// JSON file; see [`crate::keystore`]. Off by default.
    pub secure_storage: bool,
}

impl Config {
    /// A configuration with no homes: nothing is assumed about where an
    /// account lives.
    pub fn new(storage: impl Into<PathBuf>, device_name: impl Into<String>) -> Self {
        Config {
            homes: Vec::new(),
            storage: storage.into(),
            device_name: device_name.into(),
            secure_storage: false,
        }
    }

    /// Keeps the device key seeds in the platform credential store.
    pub fn with_secure_storage(mut self) -> Self {
        self.secure_storage = true;
        self
    }

    /// Seeds a home for a new account. Repeat for more.
    pub fn with_home(mut self, url: impl Into<String>) -> Self {
        let url = url.into().trim_end_matches('/').to_string();
        if !self.homes.contains(&url) {
            self.homes.push(url);
        }
        self
    }
}

/// The root authority, derived from the recovery phrase.
///
/// The root key is never written to a device store. The client holds it
/// only while it sets up an account, recovers one, or performs a rare
/// root-signed action, and then drops it.
pub struct RootAuthority {
    key: pamp::crypto::RootSecretKey,
}

impl RootAuthority {
    /// Makes a new recovery phrase and derives the root key from it.
    pub fn generate() -> Result<(Self, String)> {
        let phrase = pamp::phrase::generate_phrase()?;
        let key = pamp::phrase::derive_root_key(&phrase)?;
        Ok((RootAuthority { key }, phrase))
    }

    /// Derives the root key from an existing recovery phrase.
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        Ok(RootAuthority {
            key: pamp::phrase::derive_root_key(phrase)?,
        })
    }

    /// The root key seed, for handing this session's authority to a
    /// restarted process over a pipe (never written anywhere).
    pub fn to_seed(&self) -> Vec<u8> {
        self.key.to_seed()
    }

    /// The authority of a seed handed over by an earlier process.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        Ok(RootAuthority {
            key: pamp::crypto::RootSecretKey::from_seed(seed)?,
        })
    }

    pub fn public(&self) -> RootPublicKey {
        self.key.public()
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        pamp::crypto::root_sign(&self.key, msg)
    }
}

/// This device's identity. It holds device keys only.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    /// The 48-octet account id, as hex.
    pub account_id: String,
    /// The 16-octet device id, as hex.
    pub device_id: String,
    /// The device name.
    pub name: String,
    /// The root public key, as hex. Verification material only.
    #[serde(default)]
    pub root_pk: String,
    /// Device Ed448 and ML-DSA seeds, as hex.
    #[serde(default)]
    pub device_sig_seed: String,
    /// Device X448 and ML-KEM seeds, as hex.
    #[serde(default)]
    pub device_kem_seed: String,
    /// Device hybrid signature public key, as hex.
    #[serde(default)]
    pub device_sig_pk: String,
    /// Device hybrid KEM public key, as hex.
    #[serde(default)]
    pub device_kem_pk: String,
}

impl Identity {
    /// Makes a device identity under an existing root public key.
    fn enroll(name: &str, root_pk: &RootPublicKey) -> Result<Self> {
        use pamp::crypto as c;
        let (sig_sk, sig_pk) = c::device_sig_keygen()?;
        let (kem_sk, kem_pk) = c::kem_keygen()?;
        Ok(Identity {
            account_id: hex_encode(&c::account_id(root_pk)?),
            device_id: hex_encode(&c::device_id(&sig_pk, &kem_pk)?),
            name: name.to_string(),
            root_pk: hex_encode(&root_pk.to_bytes()),
            device_sig_seed: hex_encode(&sig_sk.to_seed()),
            device_kem_seed: hex_encode(&kem_sk.to_seed()),
            device_sig_pk: hex_encode(&sig_pk.to_bytes()),
            device_kem_pk: hex_encode(&kem_pk.to_bytes()),
        })
    }

    /// An identity from keys made elsewhere (a device pairing into an
    /// account it does not hold the root key of).
    pub fn from_keys(
        name: &str,
        root_pk: &RootPublicKey,
        sig_sk: &pamp::crypto::DeviceSigSecretKey,
        kem_sk: &pamp::crypto::KemSecretKey,
    ) -> Result<Self> {
        use pamp::crypto as c;
        let sig_pk = sig_sk.public();
        let kem_pk = kem_sk.public();
        Ok(Identity {
            account_id: hex_encode(&c::account_id(root_pk)?),
            device_id: hex_encode(&c::device_id(&sig_pk, &kem_pk)?),
            name: name.to_string(),
            root_pk: hex_encode(&root_pk.to_bytes()),
            device_sig_seed: hex_encode(&sig_sk.to_seed()),
            device_kem_seed: hex_encode(&kem_sk.to_seed()),
            device_sig_pk: hex_encode(&sig_pk.to_bytes()),
            device_kem_pk: hex_encode(&kem_pk.to_bytes()),
        })
    }

    fn has_keys(&self) -> bool {
        !self.device_sig_seed.is_empty()
            && !self.device_kem_seed.is_empty()
            && !self.root_pk.is_empty()
    }

    pub fn root_public(&self) -> Result<RootPublicKey> {
        Ok(RootPublicKey::from_bytes(&hex_decode(&self.root_pk)?)?)
    }

    pub fn device_sig_secret(&self) -> Result<pamp::crypto::DeviceSigSecretKey> {
        Ok(pamp::crypto::DeviceSigSecretKey::from_seed(&hex_decode(
            &self.device_sig_seed,
        )?)?)
    }

    pub fn device_kem_secret(&self) -> Result<pamp::crypto::KemSecretKey> {
        Ok(pamp::crypto::KemSecretKey::from_seed(&hex_decode(
            &self.device_kem_seed,
        )?)?)
    }

    pub fn device_sig_public(&self) -> Result<pamp::crypto::DeviceSigPublicKey> {
        Ok(pamp::crypto::DeviceSigPublicKey::from_bytes(&hex_decode(
            &self.device_sig_pk,
        )?)?)
    }

    pub fn device_kem_public(&self) -> Result<pamp::crypto::KemPublicKey> {
        Ok(pamp::crypto::KemPublicKey::from_bytes(&hex_decode(
            &self.device_kem_pk,
        )?)?)
    }

    pub fn account_bytes(&self) -> Result<AccountId> {
        let v = hex_decode(&self.account_id)?;
        v.try_into()
            .map_err(|_| Error::Crypto("account id size".into()))
    }

    pub fn device_bytes(&self) -> Result<[u8; 16]> {
        let v = hex_decode(&self.device_id)?;
        v.try_into()
            .map_err(|_| Error::Crypto("device id size".into()))
    }
}

/// One peer session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    /// The peer account id, as hex.
    pub peer: String,
    pub k_root: String,
    /// The sending chain key: this device's direction of the session.
    pub k_chain: String,
    /// The receiving chain key: the peer device's direction. Two chains
    /// so messages crossing in flight never collide (pinned for -01; see
    /// [`direction_chain`]). Empty in a session stored before the split,
    /// which cannot continue.
    #[serde(default)]
    pub k_recv: String,
    pub send_counter: u64,
    pub recv_counter: u64,
    /// Chains for counters skipped by an out-of-order arrival.
    #[serde(default)]
    pub skipped: Vec<(u64, String)>,
    /// When each skipped key was stored, by counter; keys older than 7
    /// days are discarded.
    #[serde(default)]
    pub skipped_at: BTreeMap<u64, u64>,
    /// Recent `(counter, nonce)` pairs, to reject a replay.
    #[serde(default)]
    pub replay: Vec<(u64, String)>,
    /// The peer's announced mailbox key (hex), from their epoch
    /// announcement in the first message (relay draft, "The first
    /// message and the reply path").
    #[serde(default)]
    pub peer_mailbox_key: Option<String>,
    /// The deposit capability the peer issued for their mailbox (hex),
    /// from the same announcement; the first home's.
    #[serde(default)]
    pub peer_deposit_cap: Option<String>,
    /// Every `(home id, capability)` pair the peer's announcement
    /// issued, as hex: one pair per home (relay draft, "Homes, two of
    /// them" - the announcement's homes list).
    #[serde(default)]
    pub peer_home_caps: Vec<(String, String)>,
    /// The peer's mailbox epoch, from the same announcement.
    #[serde(default)]
    pub peer_epoch: Option<u64>,
    /// This side's ratchet KEM secret key seed (hex), offered in
    /// session-init; rekey answers decapsulate with it.
    #[serde(default)]
    pub ratchet_seed: Option<String>,
    /// The peer's latest ratchet KEM offer (hex of the public key
    /// bytes), from session-init field 4 or a rekey's new offer.
    #[serde(default)]
    pub peer_ratchet_pk: Option<String>,
    /// Count of rekeys this side has sent (the rekey round).
    #[serde(default)]
    pub my_rekey_round: u64,
    /// The highest peer rekey round seen; stale rekeys are dropped.
    #[serde(default)]
    pub peer_rekey_round: u64,
    /// Messages sent since this side's last rekey.
    #[serde(default)]
    pub msgs_since_rekey: u64,
    /// Unix seconds of this side's last rekey.
    #[serde(default)]
    pub last_rekey_at: u64,
    /// My mailbox epoch: 0 until rotation.
    #[serde(default)]
    pub my_epoch: u64,
    /// My mailbox key for `my_epoch` (hex). Absent at epoch 0, where
    /// the key derives from the session root.
    #[serde(default)]
    pub my_mailbox_key: Option<String>,
    /// Set when a completed rekey asks for a new epoch announcement;
    /// the fetch path performs it.
    #[serde(default)]
    pub pending_rotation: bool,
}

impl Session {
    fn new(me: &PeerDevice, peer: &PeerDevice, keys: &KeySchedule) -> Self {
        Session {
            peer: hex_encode(&peer.account),
            k_root: hex_encode(&keys.k_root),
            k_chain: hex_encode(&direction_chain(&keys.k_chain, me)),
            k_recv: hex_encode(&direction_chain(&keys.k_chain, peer)),
            send_counter: 0,
            recv_counter: 0,
            skipped: Vec::new(),
            skipped_at: BTreeMap::new(),
            replay: Vec::new(),
            peer_mailbox_key: None,
            peer_deposit_cap: None,
            peer_home_caps: Vec::new(),
            peer_epoch: None,
            ratchet_seed: None,
            peer_ratchet_pk: None,
            my_rekey_round: 0,
            peer_rekey_round: 0,
            msgs_since_rekey: 0,
            my_epoch: 0,
            my_mailbox_key: None,
            pending_rotation: false,
            last_rekey_at: now_secs(),
        }
    }

    /// The sending chain.
    fn chain(&self) -> Result<[u8; 64]> {
        hex_decode(&self.k_chain)?
            .try_into()
            .map_err(|_| Error::Crypto("chain size".into()))
    }

    /// The receiving chain.
    fn recv_chain(&self) -> Result<[u8; 64]> {
        if self.k_recv.is_empty() {
            return Err(Error::Crypto(
                "this session predates per-direction chains: make contact again".into(),
            ));
        }
        hex_decode(&self.k_recv)?
            .try_into()
            .map_err(|_| Error::Crypto("chain size".into()))
    }
}

/// A stored envelope waiting for the relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxItem {
    pub peer: String,
    pub envelope_hex: String,
}

/// A contact in the local address book.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub account_id: String,
    pub name: String,
    pub verified: bool,
}

/// One message held in the local store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub peer: String,
    /// `in` or `out`.
    pub direction: String,
    pub content_type: u64,
    pub payload_hex: String,
    pub at: u64,
    #[serde(default)]
    pub parent_id: u64,
    /// For a received 1:1 message: the hash of its sealed envelope, under
    /// which the envelope and its franking tag are kept for an abuse
    /// report (content draft, "Abuse reporting").
    #[serde(default)]
    pub envelope_hash: String,
}

impl StoredMessage {
    pub fn payload(&self) -> Vec<u8> {
        hex_decode(&self.payload_hex).unwrap_or_default()
    }

    pub fn text(&self) -> Option<String> {
        String::from_utf8(self.payload()).ok()
    }
}

/// The client state that is written to disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    identity: Identity,
    sessions: BTreeMap<String, Session>,
    outbox: Vec<OutboxItem>,
    contacts: BTreeMap<String, Contact>,
    rooms: BTreeMap<String, String>,
    channel_posts: Vec<String>,
    messages: Vec<StoredMessage>,
    /// The home signing key this client pinned, as hex. Empty acks from an
    /// edition-0 home are accepted; a present signature must verify.
    #[serde(default)]
    pinned_home_key: Option<String>,
    /// This device's capability, as hex: 32 random bytes generated once,
    /// used to register and fetch this account's mailboxes (relay draft,
    /// "capability-issue", device scope).
    #[serde(default)]
    device_capability: Option<String>,
    /// The intro secret of the live contact code, as hex. Chosen per
    /// token and never published (locator draft, "Contact token").
    #[serde(default)]
    intro_secret: Option<String>,
    /// The contact-token salt, kept so the code is stable across restarts.
    #[serde(default)]
    token_salt: Option<String>,
    /// This account's published locator record, as hex, so the intro
    /// mailbox token can be read back for fetching.
    #[serde(default)]
    my_locator: Option<String>,
    /// The second home's signing key, as hex, pinned like the first
    /// (relay draft, "Homes, two of them").
    #[serde(default)]
    second_home_key: Option<String>,
    /// The newest transparency-log head seen at each home, by home id
    /// hex: `(size, root hex)`. A later head must extend it (locator
    /// draft, "Key transparency"; the consistency proof).
    #[serde(default)]
    kt_heads: BTreeMap<String, (u64, String)>,
    /// The newest canary bucket seen at each home, by home key hex.
    /// Once a home has published a canary, silence or a late one is a
    /// refusal (relay draft, "Canary and seizure disclosure").
    #[serde(default)]
    canaries: BTreeMap<String, u64>,
    #[serde(default)]
    canary_chain: BTreeMap<String, (u64, String)>,
    /// Room states by room id hex, each the hex of its CBOR (room
    /// module).
    #[serde(default)]
    room_states: BTreeMap<String, String>,
    /// Verified contact packs by account hex: (record hex, code hex).
    #[serde(default)]
    contact_packs: BTreeMap<String, (String, String)>,
    /// Active device signature keys by account hex, from verified rosters.
    #[serde(default)]
    peer_signers: BTreeMap<String, Vec<String>>,
    /// This account's other devices' roster entries, each the hex of its
    /// CBOR.
    #[serde(default)]
    own_devices: Vec<String>,
    /// The account's 32-byte sync secret (devices draft, "Sync blob").
    #[serde(default)]
    sync_secret: Option<String>,
    /// A pairing this device offered and has not completed: the PSK hex.
    #[serde(default)]
    pending_pair: Option<String>,
    /// History owed to a paired device: (device id hex, since).
    #[serde(default)]
    pending_history: Option<(String, u64)>,
    /// Receipts held, `home-id.mailbox-commit.seq` hex to envelope hash
    /// hex (relay draft, "Divergence receipts").
    #[serde(default)]
    receipts: BTreeMap<String, String>,
    /// Home keys (hex) proven broken by equivocation evidence.
    #[serde(default)]
    broken_homes: Vec<String>,
    /// This device's one-time KEM spool: (key id, seed hex, first used).
    #[serde(default)]
    spool: Vec<(u64, String, Option<u64>)>,
    /// Home ids (hex) whose logs showed split views.
    #[serde(default)]
    refused_logs: Vec<String>,
    #[serde(default)]
    own_device_caps: BTreeMap<String, String>,
    #[serde(default)]
    sync_rotation: u64,
    #[serde(default)]
    last_sync_version: u64,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    franked_sent: Vec<(String, String)>,
    #[serde(default)]
    franked_recv: Vec<(String, String, String)>,
    #[serde(default)]
    call_bases: BTreeMap<String, String>,
    #[serde(default)]
    pending_offers: Vec<String>,
    #[serde(default)]
    ble_secret: Option<String>,
    #[serde(default)]
    peer_ble_secrets: BTreeMap<String, String>,
    #[serde(default)]
    ble_queue: BTreeMap<String, Vec<(String, String, u64)>>,
    #[serde(default)]
    last_ble_typing: u64,
    #[serde(default)]
    ble_rx: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    secret_owed: Vec<String>,
    /// The ack log, each entry the hex of its CBOR.
    #[serde(default)]
    ack_log: Vec<String>,
    /// The account's homes, in the order the user set them. Empty is a
    /// valid account: it reaches nobody until a home is added.
    #[serde(default)]
    homes: Vec<String>,
}

/// A locator record found through the transparency log, verified, and
/// any staged update the log holds for it.
#[derive(Clone, Debug)]
pub struct Lookup {
    pub record: pamp::LocatorRecord,
    /// A merged update whose effective time is still ahead: show
    /// "locator change pending".
    pub staged: Option<pamp::LocatorRecord>,
}

/// One device of a peer account: sessions run between devices (per-device
/// sessions, pinned for -01: the -00 account-level session cannot be
/// shared by an account's sending devices without key reuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerDevice {
    pub account: AccountId,
    pub device: [u8; 16],
}

impl PeerDevice {
    pub fn new(account: AccountId, device: [u8; 16]) -> Self {
        PeerDevice { account, device }
    }

    /// The session map key: `account hex "." device hex`.
    pub fn key(&self) -> String {
        format!("{}.{}", hex_encode(&self.account), hex_encode(&self.device))
    }

    /// Parses a session map key.
    pub fn from_key(key: &str) -> Result<Self> {
        let (a, d) = key
            .split_once('.')
            .ok_or_else(|| Error::Crypto("session key without a device".into()))?;
        Ok(PeerDevice {
            account: hex_decode(a)?
                .try_into()
                .map_err(|_| Error::Crypto("account id size".into()))?,
            device: hex_decode(d)?
                .try_into()
                .map_err(|_| Error::Crypto("device id size".into()))?,
        })
    }
}

/// A Stillpost client.
pub struct Client {
    pub config: Config,
    pub identity: Identity,
    pub sessions: BTreeMap<String, Session>,
    pub outbox: Vec<OutboxItem>,
    pub contacts: BTreeMap<String, Contact>,
    pub rooms: BTreeMap<String, String>,
    pub channel_posts: Vec<String>,
    pub messages: Vec<StoredMessage>,
    /// The home signing key this client pinned, as hex.
    pub pinned_home_key: Option<String>,
    /// This device's capability, as hex.
    pub device_capability: Option<String>,
    /// The intro secret of the live contact code, as hex.
    pub intro_secret: Option<String>,
    /// The contact-token salt (hex), kept so `:code` does not change when a
    /// record is rebuilt in a new process.
    pub token_salt: Option<String>,
    /// The highest locator version seen for this account (never saved:
    /// it is what this session learned from the home).
    pub latest_own: Option<u64>,
    /// This account's published locator record, as hex.
    pub my_locator: Option<String>,
    /// The second home's signing key, as hex.
    pub second_home_key: Option<String>,
    /// The newest log head seen at each home: `(size, root hex)`.
    pub kt_heads: BTreeMap<String, (u64, String)>,
    /// The newest canary bucket seen at each home, by home key hex.
    pub canaries: BTreeMap<String, u64>,
    /// The last chained canary seen per home (hex key): its sequence and
    /// SHA-512/32 of the signed statement, so a fork or rollback is
    /// caught (relay draft; chained canaries pinned for -01).
    pub canary_chain: BTreeMap<String, (u64, String)>,
    /// Room states by room id hex (room module).
    pub room_states: BTreeMap<String, String>,
    /// Verified contact packs, by account hex: (record hex, code hex).
    /// They let any of this account's devices open sessions with a
    /// contact's devices, and travel to a new device at pairing.
    pub contact_packs: BTreeMap<String, (String, String)>,
    /// The active device signature keys of each contact (hex), from its
    /// verified roster; signed rooms take members' signers from here.
    pub peer_signers: BTreeMap<String, Vec<String>>,
    /// This account's other devices' roster entries (CBOR hex).
    pub own_devices: Vec<String>,
    /// The account's sync secret, hex.
    pub sync_secret: Option<String>,
    /// A pairing this device offered, its PSK hex.
    pub pending_pair: Option<String>,
    /// History owed to a paired device: (device id hex, since), sent once
    /// that device's session can take it.
    pub pending_history: Option<(String, u64)>,
    /// Receipts held: `home-id.mailbox-commit.seq` to envelope hash.
    pub receipts: BTreeMap<String, String>,
    /// Home keys (hex) proven broken by two receipts that disagree.
    pub broken_homes: Vec<String>,
    /// This device's one-time KEM spool (core draft, "One-time prekey
    /// spool"): `(key id, seed hex, first used at)`. Published unused
    /// keys go in the record's intro key; a used key's secret is kept a
    /// day for a second sender who picked the same key, then erased.
    pub spool: Vec<(u64, String, Option<u64>)>,
    /// Home ids (hex) whose transparency logs showed split views
    /// (locator draft, "Split views"): refused until replaced.
    pub refused_logs: Vec<String>,
    /// Paired devices' device-capability hashes, by device id hex, so a
    /// removal can revoke them at the homes.
    pub own_device_caps: BTreeMap<String, String>,
    /// The highest sync-key rotation counter seen.
    pub sync_rotation: u64,
    /// The newest sync blob version seen (rollback detection).
    pub last_sync_version: u64,
    /// Set when this device has been revoked from its account.
    pub revoked: bool,
    /// Franking tags of sealed bodies this device sent: (envelope hash,
    /// tag), both hex (content draft, "Abuse reporting").
    pub franked_sent: Vec<(String, String)>,
    /// Sealed bodies this device opened, kept for a report: (envelope
    /// hash, envelope, tag), hex.
    pub franked_recv: Vec<(String, String, String)>,
    /// The hash of the envelope `open_envelope` opened last, for the
    /// message stored from it.
    last_opened: Option<String>,
    /// Whether the device key seeds are already in the platform store, so
    /// an ordinary save does not touch it again.
    secrets_stowed: std::sync::atomic::AtomicBool,
    /// 1:1 call bases by peer device key, hex (calls draft, "1:1 calls").
    pub call_bases: BTreeMap<String, String>,
    /// Peer devices whose call offer awaits an answer or a hangup (calls
    /// draft: a client that receives an offer MUST reply with one).
    pub pending_offers: Vec<String>,
    /// This account's BLE secret, hex (BLE draft, "Discovery").
    pub ble_secret: Option<String>,
    /// Contacts' BLE secrets by account hex, so their advertisement
    /// hints can be recognised.
    pub peer_ble_secrets: BTreeMap<String, String>,
    /// Envelopes waiting for a peer device in range over BLE: peer
    /// device key to (offline token hex, encoded envelope hex, queued
    /// at), with a
    /// TTL of 7 days.
    pub ble_queue: BTreeMap<String, Vec<(String, String, u64)>>,
    /// When a typing indicator last went out over BLE, for the
    /// 30-second minimum interval.
    pub(crate) last_ble_typing: u64,
    /// Envelope chunks received over BLE, per peer device, until they
    /// form one complete CBOR item.
    pub ble_rx: BTreeMap<String, Vec<u8>>,
    /// Peer devices still owed this account's BLE secret: a first
    /// contact cannot send it until the reply names a capability.
    pub(crate) secret_owed: Vec<String>,
    /// Heads gossiped by peers, waiting to be compared.
    gossip_in: Vec<(AccountId, pamp::KtHead)>,
    /// Messages this account's other devices sent, as their transcripts
    /// arrive: `(peer account, text)`. Not persisted; a caller drains it
    /// to show them (the messages themselves are stored).
    pub synced_sent: Vec<(AccountId, String)>,
    /// Received messages that arrived by history transfer, likewise.
    pub synced_received: Vec<(AccountId, String)>,
    /// Bytes a container adds around the next sealed body (the first
    /// message's session-init), so the whole envelope fills its bucket.
    pub(crate) pad_overhead: usize,
    /// Things the user must be told (exhaustion, staged changes, home
    /// refusals): drained by the interface.
    pub notices: Vec<String>,
    /// Content the client dropped as unrecognised, and other protocol
    /// violations, as log lines (content draft: "MUST drop the message
    /// and log it").
    pub protocol_log: Vec<String>,
    /// This device's recent fetches and acks, for the sync blob's ack
    /// log (relay draft, "Divergence receipts"), newest last.
    pub ack_log: Vec<pamp::AckLogEntry>,
    /// The account's homes, in the user's order (`homes`, `add_home`,
    /// `remove_home`).
    homes: Vec<String>,
}

/// An onion hop as a sender holds it: its address and its channel key,
/// read from its signed hop record (onion draft, "Choosing hops").
#[derive(Clone, Debug)]
pub struct OnionHop {
    pub url: String,
    pub channel_key: pamp::crypto::KemPublicKey,
}

/// The size classes of the shaping profile, in bytes, class 0 to 6.
const SIZE_CLASSES: [usize; 7] = [256, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576];

fn bstr_header(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

/// Fill length that brings an encoding of `base` bytes (with an empty
/// fill) to `target`, or one byte short across a header boundary.
fn fill_for(base: usize, target: usize) -> Option<usize> {
    let room = (target + 1).checked_sub(base)?;
    let pick = |room: usize| {
        [1usize, 2, 3, 5]
            .iter()
            .filter_map(|h| room.checked_sub(*h).filter(|n| bstr_header(*n) == *h))
            .max()
    };
    pick(room).or_else(|| room.checked_sub(1).and_then(pick))
}

/// Ack log entries kept (relay draft, "Divergence receipts": the log is
/// for recent loss attribution, not history).
pub const ACK_LOG_MAX: usize = 512;

/// What one probe of a home found (relay draft, "Probes"). Every entry
/// in `violations` is a broken expectation the caller reports loudly
/// and counts toward migration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeReport {
    pub violations: Vec<String>,
}

impl ProbeReport {
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

/// What a home's canary and disclosures say (relay draft, "Canary and
/// seizure disclosure").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeHealth {
    /// The bucket of the current canary, or `None` for a home that has
    /// never published one. A home that published once and then went
    /// silent or late is not `None`: `check_home` refuses it.
    pub canary_bucket: Option<u64>,
    /// Mailbox tokens the home has disclosed as seized, verified under
    /// its key. Those mailboxes are burned; their sessions rotate.
    pub disclosed: Vec<[u8; 32]>,
}

impl Client {
    /// Sets up a new account: makes a recovery phrase, derives the root
    /// key, and enrols this device. The phrase is shown once and never
    /// stored. The caller drops the authority after setup.
    pub fn setup(config: Config) -> Result<(Self, String)> {
        let (authority, phrase) = RootAuthority::generate()?;
        let client = Client::join(config, &authority)?;
        Ok((client, phrase))
    }

    /// Enrols this device under an existing root authority.
    pub fn join(config: Config, authority: &RootAuthority) -> Result<Self> {
        let identity = Identity::enroll(&config.device_name, &authority.public())?;
        Self::join_with_identity(config, identity)
    }

    fn join_with_identity(config: Config, identity: Identity) -> Result<Self> {
        let homes = config.homes.clone();
        let client = Client {
            identity,
            config,
            sessions: BTreeMap::new(),
            outbox: Vec::new(),
            contacts: BTreeMap::new(),
            rooms: BTreeMap::new(),
            channel_posts: Vec::new(),
            messages: Vec::new(),
            pinned_home_key: None,
            device_capability: None,
            intro_secret: None,
            token_salt: None,
            latest_own: None,
            my_locator: None,
            second_home_key: None,
            kt_heads: BTreeMap::new(),
            canaries: BTreeMap::new(),
            canary_chain: BTreeMap::new(),
            room_states: BTreeMap::new(),
            contact_packs: BTreeMap::new(),
            peer_signers: BTreeMap::new(),
            own_devices: Vec::new(),
            sync_secret: None,
            pending_pair: None,
            pending_history: None,
            receipts: BTreeMap::new(),
            broken_homes: Vec::new(),
            spool: Vec::new(),
            refused_logs: Vec::new(),
            gossip_in: Vec::new(),
            own_device_caps: BTreeMap::new(),
            sync_rotation: 0,
            last_sync_version: 0,
            revoked: false,
            franked_sent: Vec::new(),
            franked_recv: Vec::new(),
            last_opened: None,
            secrets_stowed: std::sync::atomic::AtomicBool::new(false),
            call_bases: BTreeMap::new(),
            pending_offers: Vec::new(),
            ble_secret: None,
            peer_ble_secrets: BTreeMap::new(),
            ble_queue: BTreeMap::new(),
            last_ble_typing: 0,
            ble_rx: BTreeMap::new(),
            secret_owed: Vec::new(),
            synced_sent: Vec::new(),
            synced_received: Vec::new(),
            pad_overhead: 0,
            notices: Vec::new(),
            protocol_log: Vec::new(),
            ack_log: Vec::new(),
            homes,
        };
        client.save()?;
        Ok(client)
    }

    /// Recovers an account from its recovery phrase and enrols this
    /// device. The authority is returned for the caller to use and drop.
    pub fn recover(config: Config, phrase: &str) -> Result<(Self, RootAuthority)> {
        let authority = RootAuthority::from_phrase(phrase)?;
        let client = Client::join(config, &authority)?;
        Ok((client, authority))
    }

    /// Loads a client from `config.storage/client.json`.
    pub fn load(config: Config) -> Result<Self> {
        let path = state_path(&config.storage);
        let raw = fs::read_to_string(&path)?;
        let mut state: State = serde_json::from_str(&raw)?;
        let mut secrets_stowed = false;
        if config.secure_storage {
            let store = crate::keystore::platform_store()?;
            // A file from before native storage keeps its seeds until the
            // next save stows them.
            secrets_stowed = crate::keystore::restore(&mut state.identity, store.as_ref())?;
        }
        let client = Client {
            config,
            identity: state.identity,
            sessions: state.sessions,
            outbox: state.outbox,
            contacts: state.contacts,
            rooms: state.rooms,
            channel_posts: state.channel_posts,
            messages: state.messages,
            pinned_home_key: state.pinned_home_key,
            device_capability: state.device_capability,
            intro_secret: state.intro_secret,
            token_salt: state.token_salt,
            latest_own: None,
            my_locator: state.my_locator,
            second_home_key: state.second_home_key,
            kt_heads: state.kt_heads,
            canaries: state.canaries,
            canary_chain: state.canary_chain,
            room_states: state.room_states,
            contact_packs: state.contact_packs,
            peer_signers: state.peer_signers,
            own_devices: state.own_devices,
            sync_secret: state.sync_secret,
            pending_pair: state.pending_pair,
            pending_history: state.pending_history,
            receipts: state.receipts,
            broken_homes: state.broken_homes,
            spool: state.spool,
            refused_logs: state.refused_logs,
            gossip_in: Vec::new(),
            own_device_caps: state.own_device_caps,
            sync_rotation: state.sync_rotation,
            last_sync_version: state.last_sync_version,
            revoked: state.revoked,
            franked_sent: state.franked_sent,
            franked_recv: state.franked_recv,
            last_opened: None,
            secrets_stowed: std::sync::atomic::AtomicBool::new(secrets_stowed),
            call_bases: state.call_bases,
            pending_offers: state.pending_offers,
            ble_secret: state.ble_secret,
            peer_ble_secrets: state.peer_ble_secrets,
            ble_queue: state.ble_queue,
            last_ble_typing: state.last_ble_typing,
            ble_rx: state.ble_rx,
            secret_owed: state.secret_owed,
            synced_sent: Vec::new(),
            synced_received: Vec::new(),
            pad_overhead: 0,
            notices: Vec::new(),
            protocol_log: Vec::new(),
            ack_log: state
                .ack_log
                .iter()
                .filter_map(|h| hex_decode(h).ok())
                .filter_map(|b| pamp::cbor::decode(&b).ok())
                .filter_map(|v| pamp::AckLogEntry::from_value(&v).ok())
                .collect(),
            homes: state.homes,
        };
        if !client.identity.has_keys() {
            return Err(Error::Crypto(
                "identity is incomplete; enrol the device or recover it from the phrase".into(),
            ));
        }
        Ok(client)
    }

    /// Loads a client. A missing store is an error: an account starts with
    /// setup, join or recover, so that no client quietly makes a root key.
    pub fn open(config: Config) -> Result<Self> {
        if state_path(&config.storage).exists() {
            Self::load(config)
        } else {
            Err(Error::NotFound(
                "no client store; call setup, join or recover".into(),
            ))
        }
    }

    fn state(&self) -> State {
        State {
            identity: self.identity.clone(),
            sessions: self.sessions.clone(),
            outbox: self.outbox.clone(),
            contacts: self.contacts.clone(),
            rooms: self.rooms.clone(),
            channel_posts: self.channel_posts.clone(),
            messages: self.messages.clone(),
            pinned_home_key: self.pinned_home_key.clone(),
            device_capability: self.device_capability.clone(),
            intro_secret: self.intro_secret.clone(),
            token_salt: self.token_salt.clone(),
            my_locator: self.my_locator.clone(),
            second_home_key: self.second_home_key.clone(),
            kt_heads: self.kt_heads.clone(),
            canaries: self.canaries.clone(),
            canary_chain: self.canary_chain.clone(),
            room_states: self.room_states.clone(),
            contact_packs: self.contact_packs.clone(),
            peer_signers: self.peer_signers.clone(),
            own_devices: self.own_devices.clone(),
            sync_secret: self.sync_secret.clone(),
            pending_pair: self.pending_pair.clone(),
            pending_history: self.pending_history.clone(),
            receipts: self.receipts.clone(),
            broken_homes: self.broken_homes.clone(),
            spool: self.spool.clone(),
            refused_logs: self.refused_logs.clone(),
            own_device_caps: self.own_device_caps.clone(),
            sync_rotation: self.sync_rotation,
            last_sync_version: self.last_sync_version,
            revoked: self.revoked,
            franked_sent: self.franked_sent.clone(),
            franked_recv: self.franked_recv.clone(),
            call_bases: self.call_bases.clone(),
            pending_offers: self.pending_offers.clone(),
            ble_secret: self.ble_secret.clone(),
            peer_ble_secrets: self.peer_ble_secrets.clone(),
            ble_queue: self.ble_queue.clone(),
            last_ble_typing: self.last_ble_typing,
            ble_rx: self.ble_rx.clone(),
            secret_owed: self.secret_owed.clone(),
            ack_log: self
                .ack_log
                .iter()
                .filter_map(|e| pamp::cbor::encode(&e.to_value()).ok())
                .map(|b| hex_encode(&b))
                .collect(),
            homes: self.homes.clone(),
        }
    }

    /// Writes the client state to disk.
    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.config.storage)?;
        let mut state = self.state();
        // With native storage on, the file never holds the device key
        // seeds: they go to the platform store once per process (they do
        // not change while it runs).
        if self.config.secure_storage
            && !self
                .secrets_stowed
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            let store = crate::keystore::platform_store()?;
            crate::keystore::stow(&mut state.identity, store.as_ref())?;
            self.secrets_stowed
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let raw = serde_json::to_string_pretty(&state)?;
        fs::write(state_path(&self.config.storage), raw)?;
        Ok(())
    }

    /// Opens a session with a peer from the intro KEM secret and the
    /// optional pairing PSK.
    pub fn open_session(
        &mut self,
        peer: &PeerDevice,
        ss_intro: &[u8; 64],
        ss_psk: &[u8; 32],
    ) -> Result<&Session> {
        let me = self.identity.account_bytes()?;
        // Both sides must derive the same key schedule, so order the
        // accounts canonically (the session secret is fresh per device
        // pair, so two devices of one account get distinct sessions).
        let (a, b) = if me <= peer.account {
            (me, peer.account)
        } else {
            (peer.account, me)
        };
        let keys = key_schedule(&a, &b, ss_intro, ss_psk);
        let key = peer.key();
        let mine = PeerDevice::new(me, self.identity.device_bytes()?);
        self.sessions
            .insert(key.clone(), Session::new(&mine, peer, &keys));
        self.save()?;
        self.sessions.get(&key).ok_or_else(|| Error::NotFound(key))
    }

    /// Starts a session with a peer from their intro KEM key. Returns the
    /// hybrid ciphertext to send in the first message.
    pub fn start_session(
        &mut self,
        peer: &PeerDevice,
        peer_kem: &pamp::crypto::KemPublicKey,
        psk: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let (ss, ct) = pamp::crypto::kem_encapsulate(peer_kem)?;
        self.open_session(peer, &ss, psk)?;
        Ok(ct)
    }

    /// Accepts a session from a peer with the hybrid ciphertext from their
    /// first message.
    pub fn accept_session(
        &mut self,
        peer: &PeerDevice,
        ct: &[u8],
        psk: &[u8; 32],
    ) -> Result<&Session> {
        let sk = self.identity.device_kem_secret()?;
        let ss = pamp::crypto::kem_decapsulate(&sk, ct)?;
        self.open_session(peer, &ss, psk)
    }

    /// Seals one text message for a peer and queues its envelope.
    pub fn seal(&mut self, peer: &PeerDevice, plaintext: &[u8]) -> Result<Envelope> {
        let content = pamp::Content {
            content_type: 1,
            payload: plaintext.to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        };
        self.seal_content(peer, content)
    }

    /// Seals one content item for a peer and queues its envelope.
    pub fn seal_content(&mut self, peer: &PeerDevice, content: pamp::Content) -> Result<Envelope> {
        self.seal_content_bearer(peer, content, &self.bearer_capabilities())
    }

    /// Seals one content item to a peer device under the rekey cadence
    /// of `caps`: the bearer the message travels over decides when a
    /// rekey rides it (core draft, "Cadence": fields 4 and 6 of the
    /// bearer capabilities).
    pub(crate) fn seal_content_bearer(
        &mut self,
        peer: &PeerDevice,
        content: pamp::Content,
        caps: &pamp::BearerCapabilities,
    ) -> Result<Envelope> {
        use rand::RngCore;
        let cadence_msgs = caps.rekey_messages;
        let cadence_days = caps.rekey_days.unwrap_or(7);
        let key = peer.key();
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key.clone()))?;

        let chain = session.chain()?;
        // The rekey cadence: at the message or day limit, this message
        // carries a rekey (core draft, "Healing triggers"). The keys
        // of the carrying message derive from the chain in force; both
        // sides heal that chain and advance from the healed one.
        let mut rekey_out: Option<pamp::Rekey> = None;
        let mut rekey_secret: Option<[u8; 64]> = None;
        session.msgs_since_rekey += 1;
        let due = session.msgs_since_rekey >= cadence_msgs
            || now_secs().saturating_sub(session.last_rekey_at) > cadence_days * 86_400;
        if due {
            let (ratchet_sk, ratchet_pk) = pamp::crypto::kem_keygen()?;
            let mut ct_opt = None;
            if let Some(peer_pk_hex) = &session.peer_ratchet_pk {
                let pk_bytes = hex_decode(peer_pk_hex)?;
                let peer_pk = pamp::crypto::KemPublicKey::from_bytes(&pk_bytes)?;
                let (r, ct_raw) = pamp::crypto::kem_encapsulate(&peer_pk)?;
                let mut ct_x = [0u8; 56];
                ct_x.copy_from_slice(&ct_raw[..56]);
                ct_opt = Some(pamp::HybridKemCt {
                    ct_x,
                    ct_ml: ct_raw[56..].to_vec(),
                });
                rekey_secret = Some(r);
            }
            session.my_rekey_round += 1;
            session.ratchet_seed = Some(hex_encode(&ratchet_sk.to_seed()));
            session.last_rekey_at = now_secs();
            session.msgs_since_rekey = 0;
            rekey_out = Some(pamp::Rekey {
                new_ratchet_pk: pamp::HybridKemPk {
                    pk_x: ratchet_pk.x,
                    pk_ml: ratchet_pk.ml,
                },
                hybrid_kem_ct: ct_opt,
                round: session.my_rekey_round,
            });
        }
        // Message keys are zeroed when they go out of scope (core draft,
        // "Skipped keys": keys are zeroed after use).
        let (k_msg, k_mac) = pamp::message_keys(&chain);
        let (k_msg, k_mac) = (Zeroizing::new(k_msg), Zeroizing::new(k_mac));
        let counter = session.send_counter;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&counter.to_be_bytes()[4..]);
        rand::rngs::OsRng.fill_bytes(&mut nonce[4..]);

        let content_bytes = content.encode()?;
        // The body for a given fill length. Only the final one leaves
        // this device; the others are discarded unseen.
        let build = |n: usize| -> Result<Vec<u8>> {
            let fill = vec![0u8; n];
            let mac = pamp::message_mac(&k_mac, counter, &nonce, &content_bytes, &fill);
            let sealed = pamp::SealedBody {
                counter,
                nonce,
                mac,
                content: content.clone(),
                fill,
                rekey: rekey_out.clone(),
            };
            let plaintext = sealed.encode()?;
            let cipher = Aes256Gcm::new_from_slice(k_msg.as_slice())
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
                .map_err(|e| Error::Crypto(e.to_string()))?;
            // The counter and the nonce travel before the ciphertext, so
            // the receiver can pick the right chain and open the body
            // before it reads the map. The map repeats both and the
            // receiver checks them.
            let mut body = Vec::with_capacity(20 + ciphertext.len());
            body.extend_from_slice(&counter.to_be_bytes());
            body.extend_from_slice(&nonce);
            body.extend_from_slice(&ciphertext);
            Ok(body)
        };
        // Shaping (shaping draft, "Size classes"): the body is padded to
        // the smallest bucket that fits, the ratchet header, the content
        // and the fill included. The fill sits inside the AEAD.
        let body = pad_to_bucket(self.pad_overhead, build)?;
        // Every 1:1 sealed body is implicitly franked (content draft,
        // "Abuse reporting"): the tag is kept with the envelope hash
        // while K_mac is at hand, and the key is not.
        let tag = pamp::franking_tag(&pamp::franking_key(&k_mac), &body);
        let franked = (envelope_hash(&body), hex_encode(&tag));

        let mailbox_token = provisional_mailbox_token(&peer.account);
        let envelope = Envelope {
            mailbox_token,
            size_class: size_class(body.len()),
            time_class: 0,
            body,
        };

        // Heal the chain in force with the rekey secret, then advance:
        // the next message derives from the healed chain (core draft,
        // "Healing").
        let healed = match rekey_secret {
            Some(r) => pamp::heal(&chain, &r),
            None => chain,
        };
        set_chain(session, &pamp::chain_advance(&healed));
        session.send_counter += 1;
        self.franked_sent.push(franked);
        let extra = self.franked_sent.len().saturating_sub(FRANK_SENT_KEPT);
        self.franked_sent.drain(..extra);
        self.outbox.push(OutboxItem {
            peer: key,
            envelope_hex: hex_encode(&envelope.encode()?),
        });
        self.save()?;
        Ok(envelope)
    }

    /// Opens one received envelope from a peer and checks its MAC.
    pub fn open_envelope(
        &mut self,
        peer: &PeerDevice,
        envelope: &Envelope,
    ) -> Result<pamp::Content> {
        let key = peer.key();
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key))?;

        if envelope.body.len() < 8 + 12 + 16 {
            return Err(Error::Crypto("short envelope".into()));
        }
        let counter = u64::from_be_bytes(
            envelope.body[..8]
                .try_into()
                .map_err(|_| Error::Crypto("counter size".into()))?,
        );
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&envelope.body[8..20]);
        let nonce_hex = hex_encode(&nonce);
        if session
            .replay
            .iter()
            .any(|(c, n)| *c == counter && n == &nonce_hex)
        {
            return Err(Error::Crypto("replayed envelope".into()));
        }

        let chain = if counter == session.recv_counter {
            session.recv_chain()?
        } else if counter < session.recv_counter {
            let pos = session
                .skipped
                .iter()
                .position(|(c, _)| *c == counter)
                .ok_or_else(|| Error::Crypto("counter outside the window".into()))?;
            let (_, mut stored) = session.skipped.remove(pos);
            let bytes = hex_decode(&stored);
            stored.zeroize();
            let bytes = bytes?;
            bytes
                .try_into()
                .map_err(|_| Error::Crypto("chain size".into()))?
        } else {
            if counter - session.recv_counter > RECV_WINDOW {
                return Err(Error::Crypto("counter outside the window".into()));
            }
            let mut c = session.recv_chain()?;
            let mut k = session.recv_counter;
            while k < counter {
                session.skipped.push((k, hex_encode(&c)));
                session.skipped_at.insert(k, now_secs());
                c = pamp::chain_advance(&c);
                k += 1;
            }
            c
        };

        // Message keys are zeroed when they go out of scope (core draft,
        // "Skipped keys": keys are zeroed after use).
        let (k_msg, k_mac) = pamp::message_keys(&chain);
        let (k_msg, k_mac) = (Zeroizing::new(k_msg), Zeroizing::new(k_mac));
        let cipher = Aes256Gcm::new_from_slice(k_msg.as_slice())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), &envelope.body[20..])
            .map_err(|e| Error::Crypto(e.to_string()))?;

        let sealed = pamp::SealedBody::decode(&plaintext)?;
        if sealed.nonce != nonce || sealed.counter != counter {
            return Err(Error::Crypto("header mismatch".into()));
        }
        // A riding rekey heals the chain in force; stale rounds are
        // dropped (core draft, "Healing triggers").
        let mut healed_chain: Option<[u8; 64]> = None;
        if let Some(rekey) = &sealed.rekey {
            if rekey.round > session.peer_rekey_round {
                session.peer_rekey_round = rekey.round;
                let mut pk_bytes = Vec::with_capacity(56 + rekey.new_ratchet_pk.pk_ml.len());
                pk_bytes.extend_from_slice(&rekey.new_ratchet_pk.pk_x);
                pk_bytes.extend_from_slice(&rekey.new_ratchet_pk.pk_ml);
                session.peer_ratchet_pk = Some(hex_encode(&pk_bytes));
                if let Some(ct) = &rekey.hybrid_kem_ct {
                    let seed = session.ratchet_seed.as_ref().ok_or_else(|| {
                        Error::Crypto("no ratchet key to answer this rekey".into())
                    })?;
                    let sk = pamp::crypto::KemSecretKey::from_seed(&hex_decode(seed)?)?;
                    let mut ct_bytes = Vec::with_capacity(ct.ct_x.len() + ct.ct_ml.len());
                    ct_bytes.extend_from_slice(&ct.ct_x);
                    ct_bytes.extend_from_slice(&ct.ct_ml);
                    let r = pamp::crypto::kem_decapsulate(&sk, &ct_bytes)?;
                    healed_chain = Some(pamp::heal(&chain, &r));
                    // A completed rekey asks for a new epoch
                    // announcement; the fetch path performs it (relay
                    // draft, "Mailbox token").
                    session.pending_rotation = true;
                }
            }
        }
        let content_bytes = sealed.content.encode()?;
        let mac = pamp::message_mac(
            &k_mac,
            sealed.counter,
            &sealed.nonce,
            &content_bytes,
            &sealed.fill,
        );
        if !constant_time_eq(&mac, &sealed.mac) {
            return Err(Error::Crypto("bad message MAC".into()));
        }
        {
            let tag = pamp::franking_tag(&pamp::franking_key(&k_mac), &envelope.body);
            let hash = envelope_hash(&envelope.body);
            self.franked_recv
                .push((hash.clone(), hex_encode(&envelope.body), hex_encode(&tag)));
            let extra = self.franked_recv.len().saturating_sub(FRANK_RECV_KEPT);
            self.franked_recv.drain(..extra);
            self.last_opened = Some(hash);
        }
        // A 1:1 call offer names the counter of the message that carries
        // it (field 5); the call base is derived from the chain key at
        // that counter, which is the one that opened this message (calls
        // draft, "1:1 calls").
        if sealed.content.content_type == 15 {
            if let Ok(cc) = pamp::CallControl::decode(&sealed.content.payload) {
                if cc.action == 0 && cc.chain_counter == Some(counter) {
                    let base = pamp::calls::CallBase::one_to_one(&chain);
                    let k = peer.key();
                    self.call_bases.insert(k.clone(), hex_encode(&base.0));
                    if !self.pending_offers.contains(&k) {
                        self.pending_offers.push(k);
                    }
                }
            }
        }

        if counter >= session.recv_counter {
            // Advance from the healed chain when a rekey arrived (core
            // draft, "Healing": the derivation continues from the
            // healed chain).
            let next = match healed_chain {
                Some(h) => h,
                None => chain,
            };
            set_recv_chain(session, &pamp::chain_advance(&next));
            session.recv_counter = counter + 1;
        }
        session.replay.push((counter, nonce_hex));
        let floor = session.recv_counter.saturating_sub(RECV_WINDOW);
        // Bound the window by count and by age, and drop what is gone.
        let cutoff = now_secs().saturating_sub(SKIPPED_KEY_DAYS * 86_400);
        let fresh = |c: &u64, at: &BTreeMap<u64, u64>| at.get(c).is_none_or(|t| *t >= cutoff);
        let times = session.skipped_at.clone();
        session
            .skipped
            .iter_mut()
            .filter(|(c, _)| !(*c >= floor && fresh(c, &times)))
            .for_each(|(_, k)| k.zeroize());
        session
            .skipped
            .retain(|(c, k)| *c >= floor && fresh(c, &times) && !k.is_empty());
        let kept: Vec<u64> = session.skipped.iter().map(|(c, _)| *c).collect();
        session.skipped_at.retain(|c, _| kept.contains(c));
        session.replay.retain(|(c, _)| *c >= floor);
        self.save()?;
        Ok(sealed.content)
    }

    /// Mixes a rekey secret into this session's chain, as the healing step
    /// in the core document defines. Drops skipped keys and replay state.
    pub fn heal_session(&mut self, peer: &PeerDevice, secret: &[u8; 64]) -> Result<()> {
        let key = peer.key();
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key))?;
        // Both directions: the caller runs this on both sides with one
        // secret, so each side's sending chain meets the other's
        // receiving chain healed alike.
        let chain = session.chain()?;
        set_chain(session, &pamp::heal(&chain, secret));
        let recv = session.recv_chain()?;
        set_recv_chain(session, &pamp::heal(&recv, secret));
        for (_, k) in session.skipped.iter_mut() {
            k.zeroize();
        }
        session.skipped.clear();
        session.replay.clear();
        self.save()
    }

    /// This device's capability: 32 random bytes generated once and
    /// persisted (relay draft, "capability-issue", device scope).
    pub fn device_capability(&mut self) -> Result<[u8; 32]> {
        if let Some(hex) = &self.device_capability {
            let b = hex_decode(hex)?;
            return b
                .try_into()
                .map_err(|_| Error::Crypto("capability size".into()));
        }
        let mut cap = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut cap);
        self.device_capability = Some(hex_encode(&cap));
        self.save()?;
        Ok(cap)
    }

    /// Pins the home's signing key on first use and refuses, loudly,
    /// any home whose key differs from the pin, before any ciphertext
    /// is deposited with it.
    fn ensure_home_pin(&mut self, transport: &dyn Transport) -> Result<()> {
        let pk = transport.home_key()?;
        let hex = hex_encode(&pk);
        self.refuse_if_broken(&hex)?;
        match &self.pinned_home_key {
            None => {
                self.pinned_home_key = Some(hex);
                self.save()?;
                Ok(())
            }
            Some(pinned) if pinned == &hex => Ok(()),
            Some(_) => Err(Error::Crypto(
                "home key pin break: this home's key differs from the pinned one".into(),
            )),
        }
    }

    /// Records one acknowledgement in the ack log: the home, the mailbox
    /// commitment (`SHA-512("pamp/ack/mailbox/1" || token)` cut to 32,
    /// as receipts carry it), the sequence, this device. Kept to the
    /// newest [`ACK_LOG_MAX`] entries.
    fn log_ack(&mut self, home_id: Option<[u8; 32]>, token: &[u8; 32], seq: u64) {
        let (Some(home_id), Ok(device_id)) = (home_id, self.identity.device_bytes()) else {
            return;
        };
        let mut h = Sha512::new();
        h.update(b"pamp/ack/mailbox/1");
        h.update(token);
        let mut mailbox_commit = [0u8; 32];
        mailbox_commit.copy_from_slice(&h.finalize()[..32]);
        self.ack_log.push(pamp::AckLogEntry {
            home_id,
            mailbox_commit,
            seq,
            device_id,
            epoch: 0,
        });
        if self.ack_log.len() > ACK_LOG_MAX {
            let extra = self.ack_log.len() - ACK_LOG_MAX;
            self.ack_log.drain(..extra);
        }
    }

    fn refuse_if_broken(&self, home_key_hex: &str) -> Result<()> {
        if self.broken_homes.iter().any(|h| h == home_key_hex) {
            return Err(Error::Crypto(
                "home refused: it signed two receipts that disagree (equivocation); its key is broken until replaced"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Keeps a verified receipt and checks it against the ones held
    /// (relay draft, "Divergence receipts"): two receipts with the same
    /// mailbox commitment and sequence but different envelope hashes are
    /// equivocation evidence, and the home's key is treated as broken.
    fn note_receipt(
        &mut self,
        home_key: &[u8],
        token: &[u8; 32],
        seq: u64,
        envelope: &[u8],
    ) -> Result<()> {
        let mut home_id = [0u8; 32];
        home_id.copy_from_slice(&Sha512::digest(home_key)[..32]);
        let mut h = Sha512::new();
        h.update(b"pamp/ack/mailbox/1");
        h.update(token);
        let commit = h.finalize();
        let key = format!(
            "{}.{}.{seq}",
            hex_encode(&home_id),
            hex_encode(&commit[..32])
        );
        let hash = hex_encode(&Sha512::digest(envelope)[..32]);
        match self.receipts.get(&key) {
            Some(held) if *held != hash => {
                let hk = hex_encode(home_key);
                if !self.broken_homes.contains(&hk) {
                    self.broken_homes.push(hk);
                }
                self.save()?;
                Err(Error::Crypto(
                    "home equivocated: two receipts for one mailbox sequence name different envelopes"
                        .into(),
                ))
            }
            Some(_) => Ok(()),
            None => {
                self.receipts.insert(key, hash);
                // A bounded store: the oldest keys go (the map orders by
                // key, which is close enough for a cap).
                while self.receipts.len() > 8192 {
                    let first = self.receipts.keys().next().cloned();
                    if let Some(k) = first {
                        self.receipts.remove(&k);
                    }
                }
                Ok(())
            }
        }
    }

    /// Checks a home's canary and seizure disclosures (relay draft,
    /// "Canary and seizure disclosure"). The home's key must be one this
    /// client pinned. A canary is verified under it and compared with
    /// the 48-hour deadline; disclosures are verified and returned.
    ///
    /// The draft pins the canary with the home key. This client pins it
    /// on first sight: a home that has never published a canary is
    /// reported (`canary_bucket: None`) but not refused, and once one has
    /// been seen, a missing, late, rolled-back or forged canary is an
    /// error, which the caller shows loudly and treats as a reason to
    /// migrate.
    pub fn check_home(&mut self, transport: &dyn Transport) -> Result<HomeHealth> {
        let pk_bytes = transport.home_key()?;
        let key_hex = hex_encode(&pk_bytes);
        let pinned = self.pinned_home_key.as_deref() == Some(key_hex.as_str())
            || self.second_home_key.as_deref() == Some(key_hex.as_str());
        if !pinned {
            return Err(Error::Crypto(
                "canary check: this home's key is not a pinned one".into(),
            ));
        }
        let pk = RootPublicKey::from_bytes(&pk_bytes).map_err(|e| Error::Crypto(e.to_string()))?;
        let now_bucket = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0);
        let seen = self.canaries.get(&key_hex).copied();
        let canary_bucket = match transport.canary()? {
            None => match seen {
                None => None,
                Some(last) => {
                    return Err(Error::Crypto(format!(
                        "home canary gone (last seen at bucket {last}): treat this home as dead or coerced, and migrate"
                    )));
                }
            },
            Some(bytes) => {
                let signed = pamp::SignedStatement::decode(&bytes)
                    .map_err(|e| Error::Pamp(e.to_string()))?;
                signed.verify(&pk).map_err(|_| {
                    Error::Crypto("home canary does not verify under the pinned key".into())
                })?;
                let bucket = signed.statement.bucket();
                if !signed.canary_is_current(now_bucket, pamp::CANARY_DEADLINE_BUCKETS) {
                    return Err(Error::Crypto(format!(
                        "home canary late (bucket {bucket}, deadline {} hours): treat this home as dead or coerced, and migrate",
                        pamp::CANARY_DEADLINE_BUCKETS / 60
                    )));
                }
                // The chain, when the home keeps one: forward only, one
                // step, and never back to an unchained canary.
                let last = self
                    .canary_chain
                    .get(&key_hex)
                    .and_then(|(seq, h)| Some((*seq, hex_decode(h).ok()?.try_into().ok()?)));
                signed
                    .canary_follows(last)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                if let Some((seq, h)) = signed.canary_mark() {
                    if last.map(|(n, _)| n) != Some(seq) {
                        self.canary_chain
                            .insert(key_hex.clone(), (seq, hex_encode(&h)));
                    }
                }
                if let Some(last) = seen {
                    if bucket < last {
                        return Err(Error::Crypto(format!(
                            "home canary rolled back (bucket {bucket} after {last})"
                        )));
                    }
                }
                if seen != Some(bucket) {
                    self.canaries.insert(key_hex, bucket);
                    self.save()?;
                }
                Some(bucket)
            }
        };
        let mut disclosed = Vec::new();
        for bytes in transport.disclosures()? {
            let signed =
                pamp::SignedStatement::decode(&bytes).map_err(|e| Error::Pamp(e.to_string()))?;
            signed.verify(&pk).map_err(|_| {
                Error::Crypto("a seizure disclosure does not verify under the pinned key".into())
            })?;
            if let pamp::Statement::Seizure { tokens, .. } = signed.statement {
                disclosed.extend(tokens);
            }
        }
        Ok(HomeHealth {
            canary_bucket,
            disclosed,
        })
    }

    /// A transport for the second home, when the account has one.
    fn second_transport(&self) -> Option<crate::transport::HttpTransport> {
        self.homes
            .get(1)
            .map(|url| crate::transport::HttpTransport::new(url.clone()))
    }

    /// The account's homes, in the user's order. The first two carry the
    /// relay draft's two-home fan-out ("Homes, two of them"); further
    /// homes are kept for the user to promote.
    pub fn homes(&self) -> &[String] {
        &self.homes
    }

    /// The first home, if the account has any.
    pub fn primary_home(&self) -> Option<&str> {
        self.homes.first().map(String::as_str)
    }

    /// Adds a home at the end of the list (no effect if present).
    pub fn add_home(&mut self, url: &str) -> Result<()> {
        let url = url.trim_end_matches('/').to_string();
        if url.is_empty() {
            return Err(Error::NotFound("a home needs a URL".into()));
        }
        if !self.homes.contains(&url) {
            self.homes.push(url);
            self.save()?;
        }
        Ok(())
    }

    /// Removes a home. Its pinned key goes with it when it was the first
    /// or second home, so a later home in that place is pinned afresh.
    pub fn remove_home(&mut self, url: &str) -> Result<()> {
        let url = url.trim_end_matches('/');
        if let Some(i) = self.homes.iter().position(|h| h == url) {
            self.homes.remove(i);
            match i {
                0 => {
                    self.pinned_home_key = self.second_home_key.take();
                }
                1 => self.second_home_key = None,
                _ => {}
            }
            self.save()?;
        }
        Ok(())
    }

    /// Pins the second home's key on first use, mirroring the first
    /// home's pin, and returns its id. A second home that differs from
    /// its pin is refused loudly, like the first.
    fn ensure_second_pin(&mut self, transport_b: &dyn Transport) -> Result<[u8; 32]> {
        let pk = transport_b.home_key()?;
        let hex = hex_encode(&pk);
        self.refuse_if_broken(&hex)?;
        match &self.second_home_key {
            None => {
                self.second_home_key = Some(hex);
                self.save()?;
            }
            Some(pinned) if pinned == &hex => {}
            Some(_) => {
                return Err(Error::Crypto(
                    "second home pin break: this home's key differs from the pinned one".into(),
                ));
            }
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&Sha512::digest(&pk)[..32]);
        Ok(id)
    }

    /// The home id of the pinned key, as the token derivation and the
    /// signed ack input use it: SHA-512 of the canonical public key
    /// encoding, cut to 32.
    fn pinned_home_id(&self) -> Result<[u8; 32]> {
        let hex = self
            .pinned_home_key
            .as_ref()
            .ok_or_else(|| Error::NotFound("no pinned home key".into()))?;
        let pk = hex_decode(hex)?;
        let mut id = [0u8; 32];
        id.copy_from_slice(&Sha512::digest(&pk)[..32]);
        Ok(id)
    }

    fn session_of(&self, peer: &PeerDevice) -> Result<&Session> {
        self.sessions
            .get(&peer.key())
            .ok_or_else(|| Error::NotFound("no session with this peer device".into()))
    }

    /// The draft-00 session mailbox token at epoch 0 at a named home,
    /// keyed by the session's root key, with `recipient` naming the side
    /// that fetches the mailbox, so each direction of a session has its
    /// own token (relay draft, "Mailbox token").
    fn session_mailbox_for(
        &self,
        peer: &PeerDevice,
        recipient: &[u8; 16],
        home_id: &[u8; 32],
    ) -> Result<[u8; 32]> {
        let session = self.session_of(peer)?;
        let k_root: [u8; 64] = hex_decode(&session.k_root)?
            .try_into()
            .map_err(|_| Error::Crypto("root key size".into()))?;
        let k_mbox = mailbox_key_epoch0(&k_root);
        Ok(session_token(
            &k_mbox,
            &RecipientId::Device(*recipient),
            home_id,
            0,
        ))
    }

    /// The token of the PEER's receiving mailbox for the session, at
    /// their announced epoch (relay draft, "Mailbox token"). Without an
    /// announcement the token derives at epoch 0.
    fn peer_mailbox_token(&self, peer: &PeerDevice) -> Result<[u8; 32]> {
        self.peer_mailbox_token_for(peer, &self.pinned_home_id()?)
    }

    /// The peer's mailbox token at a named home: the derivation
    /// includes the home id, so each home is a different mailbox
    /// (relay draft, "Mailbox token").
    fn peer_mailbox_token_for(&self, peer: &PeerDevice, home_id: &[u8; 32]) -> Result<[u8; 32]> {
        let session = self.session_of(peer)?;
        if let (Some(key_hex), Some(epoch)) = (&session.peer_mailbox_key, session.peer_epoch) {
            let key: [u8; 32] = hex_decode(key_hex)?
                .try_into()
                .map_err(|_| Error::Crypto("mailbox key size".into()))?;
            return Ok(session_token(
                &key,
                &RecipientId::Device(peer.device),
                home_id,
                epoch,
            ));
        }
        self.session_mailbox_for(peer, &peer.device, home_id)
    }

    /// The tokens of MY receiving mailboxes for the session with `peer`:
    /// the current epoch, and the previous one while deposits may
    /// still be in flight to it.
    fn my_mailbox_tokens(&self, peer: &PeerDevice) -> Result<Vec<[u8; 32]>> {
        self.my_mailbox_tokens_for(peer, &self.pinned_home_id()?)
    }

    /// My mailbox tokens at a named home, across epochs.
    fn my_mailbox_tokens_for(
        &self,
        peer: &PeerDevice,
        home_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>> {
        let me = self.identity.device_bytes()?;
        let session = self.session_of(peer)?;
        let mut out = Vec::new();
        match &session.my_mailbox_key {
            Some(key_hex) => {
                let key: [u8; 32] = hex_decode(key_hex)?
                    .try_into()
                    .map_err(|_| Error::Crypto("mailbox key size".into()))?;
                out.push(session_token(
                    &key,
                    &RecipientId::Device(me),
                    &home_id,
                    session.my_epoch,
                ));
                if session.my_epoch > 0 {
                    // The previous epoch's key: random if it announced
                    // one, derived if it was epoch 0.
                    // The key is no longer stored after rotation, so
                    // re-derive epoch 0 only when that was the epoch.
                    if session.my_epoch == 1 {
                        let k_root: [u8; 64] = hex_decode(&session.k_root)?
                            .try_into()
                            .map_err(|_| Error::Crypto("root key size".into()))?;
                        out.push(session_token(
                            &pamp::mailbox_key_epoch0(&k_root),
                            &RecipientId::Device(me),
                            &home_id,
                            0,
                        ));
                    }
                }
            }
            None => {
                let k_root: [u8; 64] = hex_decode(&session.k_root)?
                    .try_into()
                    .map_err(|_| Error::Crypto("root key size".into()))?;
                out.push(session_token(
                    &pamp::mailbox_key_epoch0(&k_root),
                    &RecipientId::Device(me),
                    &home_id,
                    0,
                ));
            }
        }
        Ok(out)
    }

    /// Creates the mailbox this device fetches for the session with
    /// `peer`, bound to this device's capability (relay draft,
    /// "capability-issue": first claim wins, so the recipient creates
    /// each mailbox before announcing its epoch).
    pub fn register_session_mailbox(
        &mut self,
        peer: &PeerDevice,
        transport: &dyn Transport,
    ) -> Result<()> {
        self.ensure_home_pin(transport)?;
        let token = self
            .my_mailbox_tokens(peer)?
            .first()
            .copied()
            .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
        let dev = self.device_capability()?;
        transport.capability_issue(&token, 2, 0, &capability_hash(&dev), &dev)?;
        // The second home, when one is configured: its token differs,
        // because the derivation includes its home id.
        if let Some(tb) = self.second_transport() {
            let id_b = self.ensure_second_pin(&tb)?;
            let token_b = self
                .my_mailbox_tokens_for(peer, &id_b)?
                .first()
                .copied()
                .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
            crate::transport::Transport::capability_issue(
                &tb,
                &token_b,
                2,
                0,
                &capability_hash(&dev),
                &dev,
            )?;
        }
        Ok(())
    }

    /// Issues one deposit capability per configured home, each for
    /// that home's mailbox token, and returns the `(home id,
    /// capability)` pairs an announcement carries.
    pub(crate) fn issue_home_caps(
        &mut self,
        peer: &PeerDevice,
        transport: &dyn Transport,
    ) -> Result<Vec<([u8; 32], [u8; 32])>> {
        let mut pairs = Vec::new();
        let id_a = self
            .ensure_home_pin(transport)
            .ok()
            .map(|_| ())
            .and(Some(()));
        let _ = id_a;
        let home_id = self.pinned_home_id()?;
        let token = self
            .my_mailbox_tokens_for(peer, &home_id)?
            .first()
            .copied()
            .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
        let dev = self.device_capability()?;
        let mut cap = [0u8; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut cap);
        transport.capability_issue(&token, 1, 0, &capability_hash(&cap), &dev)?;
        pairs.push((home_id, cap));
        if let Some(tb) = self.second_transport() {
            let id_b = self.ensure_second_pin(&tb)?;
            let token_b = self
                .my_mailbox_tokens_for(peer, &id_b)?
                .first()
                .copied()
                .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
            let mut cap_b = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut cap_b);
            crate::transport::Transport::capability_issue(
                &tb,
                &token_b,
                1,
                0,
                &capability_hash(&cap_b),
                &dev,
            )?;
            pairs.push((id_b, cap_b));
        }
        Ok(pairs)
    }

    /// The capability the peer issued for a named home, from their
    /// announcement.
    fn peer_capability_for_home(&self, peer: &PeerDevice, home_id: &[u8; 32]) -> Option<[u8; 32]> {
        let session = self.session_of(peer).ok()?;
        let want = hex_encode(home_id);
        for (id_hex, cap_hex) in &session.peer_home_caps {
            if *id_hex == want {
                if let Ok(bytes) = hex_decode(cap_hex) {
                    return bytes.try_into().ok();
                }
            }
        }
        None
    }

    /// Issues a deposit capability for the session mailbox this device
    /// fetches with `peer`, and returns the raw capability to hand to
    /// the peer out of band (relay draft, "capability-issue", deposit
    /// scope). The home stores only its hash.
    pub fn issue_deposit_capability(
        &mut self,
        peer: &PeerDevice,
        transport: &dyn Transport,
    ) -> Result<[u8; 32]> {
        self.ensure_home_pin(transport)?;
        let token = self
            .my_mailbox_tokens(peer)?
            .first()
            .copied()
            .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
        let dev = self.device_capability()?;
        let mut cap = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut cap);
        transport.capability_issue(&token, 1, 0, &capability_hash(&cap), &dev)?;
        Ok(cap)
    }

    /// This account's published locator record, to hand to a new contact
    /// out of band until the relay serves locator operations.
    pub fn my_locator_record(&self) -> Result<pamp::LocatorRecord> {
        let hex = self
            .my_locator
            .as_ref()
            .ok_or_else(|| Error::NotFound("no locator record; build one with locator()".into()))?;
        Ok(pamp::LocatorRecord::decode(&hex_decode(hex)?)?)
    }

    /// The contact code for this account's published locator record:
    /// the record's token, its salt and the never-published intro
    /// secret (locator draft, "Contact token").
    pub fn contact_code(&self) -> Result<pamp::ContactCode> {
        let record = self.my_locator_record()?;
        let secret = self
            .intro_secret
            .as_ref()
            .ok_or_else(|| Error::NotFound("no intro secret".into()))?;
        let mut intro_secret = [0u8; 16];
        intro_secret.copy_from_slice(&hex_decode(secret)?);
        Ok(pamp::ContactCode {
            token: record.contact_token,
            salt: record.token_salt,
            intro_secret,
        })
    }

    /// Reads a hop's signed record and checks it: the signature under
    /// the hop's home key, the label, and that the record names the URL
    /// it was fetched from (onion draft, "Choosing hops"; the record's
    /// form is pinned for -01, see the relay's `onion` module).
    pub fn onion_hop(url: &str) -> Result<OnionHop> {
        let t = crate::transport::HttpTransport::new(url);
        let home = RootPublicKey::from_bytes(&t.home_key()?)?;
        let raw = t.hop_record()?;
        let bad = |why: &str| Error::Crypto(format!("hop record from {url}: {why}"));
        let pamp::cbor::Value::Map(outer) = pamp::cbor::decode(&raw)? else {
            return Err(bad("not a map"));
        };
        let field = |m: &[(pamp::cbor::Value, pamp::cbor::Value)], k: u64| {
            m.iter()
                .find(|(kk, _)| *kk == pamp::cbor::Value::Uint(k))
                .map(|(_, v)| v.clone())
        };
        let record = field(&outer, 1).ok_or_else(|| bad("no record"))?;
        let Some(pamp::cbor::Value::Bytes(sig)) = field(&outer, 2) else {
            return Err(bad("no signature"));
        };
        pamp::crypto::root_verify(&home, &pamp::cbor::encode(&record)?, &sig)
            .map_err(|_| bad("the signature does not verify under the hop's home key"))?;
        let pamp::cbor::Value::Map(fields) = record else {
            return Err(bad("the record is not a map"));
        };
        if field(&fields, 1) != Some(pamp::cbor::Value::Text("pamp/hop/1".into())) {
            return Err(bad("wrong label"));
        }
        let Some(pamp::cbor::Value::Text(named)) = field(&fields, 2) else {
            return Err(bad("no address"));
        };
        if named.trim_end_matches('/') != url.trim_end_matches('/') {
            return Err(bad("it names another address"));
        }
        let Some(pamp::cbor::Value::Bytes(key)) = field(&fields, 3) else {
            return Err(bad("no channel key"));
        };
        Ok(OnionHop {
            url: named,
            channel_key: pamp::crypto::KemPublicKey::from_bytes(&key)?,
        })
    }

    /// Sends a message to `peer` through onion hops (onion draft): the
    /// recipient home never sees this device's address. For each hop the
    /// client registers a fresh single-use onion capability, then wraps
    /// the ordinary deposit (with its delivery capability inside, for
    /// the last hop to present), pads the outer layer to the smallest
    /// size class it fits, and hands it to the first hop.
    ///
    /// There is no receipt: the home's acknowledgement stops at the last
    /// hop (onion draft, "Acknowledgements"). The message is recorded as
    /// sent; delivery shows only as the peer's own receipt or reply, and
    /// a caller that sees neither sends again on fresh hops. The second
    /// home is not used on this path. Capabilities are registered
    /// directly with each hop; the draft's advice to obtain them through
    /// another hop is the caller's to follow by its choice of transport.
    pub fn send_onion(
        &mut self,
        account: &AccountId,
        text: &str,
        hops: &[OnionHop],
        capability: &[u8; 32],
    ) -> Result<()> {
        if hops.is_empty() {
            return Err(Error::Pamp("onion: at least one hop".into()));
        }
        // The mailbox token derives from the home id, so the home must
        // already be pinned: pinning it here would mean contacting it
        // directly, from this address, which the onion exists to avoid.
        if self.pinned_home_key.is_none() {
            return Err(Error::NotFound(
                "onion: the recipient home is not pinned yet; pin it on an ordinary path first"
                    .into(),
            ));
        }
        let content = pamp::Content {
            content_type: 1,
            payload: text.as_bytes().to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        };
        let devices = self.peer_devices(account);
        if devices.is_empty() {
            return Err(Error::NotFound("no session with this peer".into()));
        }
        for peer in devices {
            self.seal_content(&peer, content.clone())?;
            let item = self
                .outbox
                .last()
                .cloned()
                .ok_or_else(|| Error::NotFound("outbox".into()))?;
            let mut req = self.deposit_request(&item)?;
            req.capability = Some(self.peer_device_capability(&peer).unwrap_or(*capability));
            // One single-use capability per hop, an hour to live.
            let expiry = now_secs() + 3600;
            let mut chain = Vec::with_capacity(hops.len());
            for (i, hop) in hops.iter().enumerate() {
                let mut cap = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut cap);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&Sha512::digest(cap)[..32]);
                crate::transport::HttpTransport::new(hop.url.clone())
                    .onion_capability_issue(&hash, expiry)?;
                let next = match hops.get(i + 1) {
                    Some(h) => h.url.clone(),
                    None => self
                        .primary_home()
                        .ok_or_else(|| Error::NotFound("onion: this account has no home".into()))?
                        .to_string(),
                };
                chain.push(pamp::onion::Hop {
                    channel_key: hop.channel_key.clone(),
                    capability: cap,
                    next: next.into_bytes(),
                });
            }
            let mut onion = pamp::onion::build(&chain, &req, Vec::new())?;
            let base = pamp::cbor::encode(&onion.to_value())?.len();
            let class = SIZE_CLASSES
                .iter()
                .copied()
                .find(|c| *c >= base)
                .ok_or_else(|| Error::Pamp("onion: the message does not fit class 6".into()))?;
            let n = fill_for(base, class).ok_or_else(|| Error::Pamp("onion: padding".into()))?;
            let mut fill = vec![0u8; n];
            rand::rngs::OsRng.fill_bytes(&mut fill);
            onion.fill = fill;
            let bytes = pamp::cbor::encode(&onion.to_value())?;
            crate::transport::HttpTransport::new(hops[0].url.clone()).onion_forward(&bytes)?;
            self.outbox.pop();
        }
        self.messages.push(StoredMessage {
            peer: hex_encode(account),
            direction: "out".into(),
            content_type: 1,
            payload_hex: hex_encode(text.as_bytes()),
            at: now_secs(),
            parent_id: 0,
            envelope_hash: String::new(),
        });
        self.save()?;
        Ok(())
    }

    /// Probes a home (relay draft, "Probes"): a deposit under a bogus
    /// capability must be refused, and this account's own locator record
    /// must come back from the log with a proof that verifies against
    /// the pinned tree head and equal to the record this client
    /// published. Both are ordinary requests, so the home cannot tell a
    /// probe from traffic. The draft's third probe, a deposit to a
    /// second device with the ack checked, is what every send already
    /// does: each ack is verified on arrival.
    ///
    /// A transport failure (the home unreachable) is an `Err`; a home
    /// that answers wrongly is a violation in the report.
    pub fn probe(&mut self, transport: &dyn Transport) -> Result<ProbeReport> {
        let mut report = ProbeReport::default();
        // 1. A bogus capability on a mailbox that exists.
        let token = self.intro_mailbox_token()?;
        let mut bogus = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bogus);
        let mut body = vec![0u8; 200];
        rand::rngs::OsRng.fill_bytes(&mut body);
        let env = Envelope {
            mailbox_token: token,
            size_class: 0,
            time_class: 0,
            body,
        };
        let req = DepositRequest {
            mailbox_token: token,
            capability: None,
            envelope: env,
        };
        match transport.deposit(&req, &bogus) {
            Ok(_) => report
                .violations
                .push("the home accepted a deposit under a bogus capability".into()),
            Err(Error::Transport(e)) if e.starts_with("relay:") => {}
            Err(e) => return Err(e),
        }
        // 2. This account's own record, through the log.
        match self.lookup(&self.contact_code()?, transport) {
            Ok(found) => {
                // The log carries the real KT proof where the published
                // record held the placeholder; every signed field must
                // match.
                let mut served = found.record;
                let mine = self.my_locator_record()?;
                served.kt_proof = mine.kt_proof.clone();
                if served != mine {
                    report.violations.push(
                        "the log serves a locator record for this account that it did not publish"
                            .into(),
                    );
                }
            }
            Err(Error::Transport(e)) if !e.starts_with("relay:") => {
                return Err(Error::Transport(e));
            }
            Err(e) => {
                // No record for this account at that home yet is not a
                // violation: a fresh account has not published.
                let text = e.to_string();
                if !(text.contains("not_found") || text.contains("not found")) {
                    report.violations.push(format!(
                        "the log check of this account's record failed: {e}"
                    ));
                }
            }
        }
        Ok(report)
    }

    /// The intro mailbox token this account publishes in its locator
    /// record (relay draft, "Intro mailbox").
    fn intro_mailbox_token(&self) -> Result<[u8; 32]> {
        let record = self.my_locator_record()?;
        let home = record
            .homes
            .first()
            .ok_or_else(|| Error::NotFound("no home in the locator record".into()))?;
        Ok(home.intro_mailbox_token)
    }

    /// Creates the account's intro mailbox at its home, bound to this
    /// device's capability, and registers the intro capability of the
    /// live contact code under it (relay draft, "Intro mailbox"). A
    /// first-contact deposit needs exactly that capability.
    pub fn register_intro_mailbox(&mut self, transport: &dyn Transport) -> Result<[u8; 32]> {
        self.ensure_home_pin(transport)?;
        let token = self.intro_mailbox_token()?;
        let home_id = self.pinned_home_id()?;
        let record = self.my_locator_record()?;
        let home = record
            .homes
            .first()
            .ok_or_else(|| Error::NotFound("no home in the locator record".into()))?;
        if home.home_id != home_id {
            return Err(Error::Crypto(
                "the locator record names another home than the pinned one".into(),
            ));
        }
        let dev = self.device_capability()?;
        transport.capability_issue(&token, 2, 0, &capability_hash(&dev), &dev)?;
        let code = self.contact_code()?;
        let cap = pamp::intro_cap(&code.intro_secret);
        transport.capability_issue(&token, 1, 0, &capability_hash(&cap), &dev)?;
        // The second home's intro mailbox, under its own token.
        if let Some(tb) = self.second_transport() {
            let id_b = self.ensure_second_pin(&tb)?;
            // The record's entry for the second home, found by its id, not
            // its position: an account lists its homes in its own order.
            let record = self.my_locator_record()?;
            if let Some(home_b) = record.homes.iter().find(|h| h.home_id == id_b) {
                let intro_b = home_b.intro_mailbox_token;
                crate::transport::Transport::capability_issue(
                    &tb,
                    &intro_b,
                    2,
                    0,
                    &capability_hash(&dev),
                    &dev,
                )?;
                crate::transport::Transport::capability_issue(
                    &tb,
                    &intro_b,
                    1,
                    0,
                    &capability_hash(&cap),
                    &dev,
                )?;
            }
        }
        Ok(token)
    }

    /// Verifies a locator record and contact code received out of band:
    /// the root signature over the record, the account identifier
    /// against the root key (locator draft, "Schema" field 13), the
    /// token against its salt (locator draft, "Contact token"), and
    /// the home it names against the pinned one.
    fn verify_locator_record(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        transport: &dyn Transport,
    ) -> Result<()> {
        self.ensure_home_pin(transport)?;
        // The signer rules: account id against field 13, the roster's
        // root signature, the device list against the roster, and field
        // 8 over the draft's signed field set (locator draft, "Signing").
        record
            .verify_signature(now_secs())
            .map_err(|e| Error::Crypto(format!("the locator record does not verify: {e}")))?;
        if !pamp::check_contact_token(&code.token, &record.account_id, &code.salt) {
            return Err(Error::Crypto(
                "the contact code does not match this account".into(),
            ));
        }
        let home_id = self.pinned_home_id()?;
        let home = record
            .homes
            .first()
            .ok_or_else(|| Error::NotFound("no home in the contact pack".into()))?;
        if home.home_id != home_id {
            return Err(Error::Crypto("the contact pack names another home".into()));
        }
        Ok(())
    }

    /// Sends a first-contact message to the sender of a locator record
    /// and contact code, through their intro mailbox (relay draft,
    /// "Intro mailbox"; core draft, "Intro key" and "Key schedule").
    /// The first message is the `FirstMessage` container: the clear
    /// `session-init` map, with this side's epoch announcement in
    /// field 7, and the sealed text. The deposit capability is the
    /// intro capability of the contact code.
    pub fn send_first_message(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        text: &str,
        transport: &dyn Transport,
    ) -> Result<DepositAck> {
        self.verify_locator_record(record, code, transport)?;
        let content = pamp::Content {
            content_type: 1,
            payload: text.as_bytes().to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        };
        let ack = self.open_device_sessions(record, code, Some(content), transport)?;
        let ack = ack.ok_or_else(|| Error::NotFound("the record lists no active device".into()))?;
        self.messages.push(StoredMessage {
            peer: hex_encode(&record.account_id),
            direction: "out".into(),
            content_type: 1,
            payload_hex: hex_encode(text.as_bytes()),
            at: now_secs(),
            parent_id: 0,
            envelope_hash: String::new(),
        });
        self.contact_packs.insert(
            hex_encode(&record.account_id),
            (hex_encode(&record.encode()?), hex_encode(&code.to_bytes())),
        );
        self.save()?;
        self.sync_sent(&record.account_id, 1, text.as_bytes(), 0, transport);
        Ok(ack)
    }

    /// Opens a session with every active device of a verified record that
    /// this client has no session with yet, each through the intro
    /// mailbox (first contact per device). `content` rides the first
    /// message; without it the message carries this side's epoch
    /// announcement only. Returns the first deposit's ack, if any device
    /// was new.
    pub fn open_device_sessions(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        content: Option<pamp::Content>,
        transport: &dyn Transport,
    ) -> Result<Option<DepositAck>> {
        let mut first = None;
        let devices: Vec<pamp::DeviceEntry> = record
            .roster
            .devices
            .iter()
            .filter(|d| d.status == pamp::identity::device_status::ACTIVE)
            .cloned()
            .collect();
        for device in devices {
            let pd = PeerDevice::new(record.account_id, device.device_id);
            if self.sessions.contains_key(&pd.key()) {
                continue;
            }
            let c = content.clone().unwrap_or(pamp::Content {
                content_type: 13,
                payload: Vec::new(),
                ttl_seconds: 0,
                thread_id: 0,
                parent_id: 0,
                parent_author: None,
            });
            let ack = self.send_first_to_device(record, code, &device, c, transport)?;
            first.get_or_insert(ack);
        }
        self.learn_peer_signers(record)?;
        Ok(first)
    }

    /// Builds the first-message envelope to one device of a contact
    /// whose verified record this client holds: the session opens here,
    /// and the envelope goes under the intro token of the record's first
    /// home. With a `transport`, this device's session mailbox is
    /// registered at its home and announced; without one, the message
    /// can travel by envelope file or BLE (envelope-file and BLE drafts,
    /// "First contact": no capability is checked, because no home is
    /// involved).
    fn build_first(
        &mut self,
        record: &pamp::LocatorRecord,
        device: &pamp::DeviceEntry,
        content: pamp::Content,
        transport: Option<&dyn Transport>,
    ) -> Result<pamp::Envelope> {
        let peer = PeerDevice::new(record.account_id, device.device_id);
        // Encapsulate to this device's KEM key from the verified roster
        // (field 3): one session per recipient device (pinned for -01;
        // -00 encapsulates once, to the record's intro key). For the
        // device that holds the intro key, a published one-time key is
        // used instead when there is one (core draft, "One-time prekey
        // spool"); with none, the message rests on the intro key alone
        // and the user is told ("Exhaustion").
        let owns_intro = device.kem_pk == record.intro_key.intro_kem_pk;
        let one_time = if owns_intro && !record.intro_key.one_time.is_empty() {
            let i = (rand::rngs::OsRng.next_u32() as usize) % record.intro_key.one_time.len();
            Some(record.intro_key.one_time[i].kem_pk.clone())
        } else {
            if owns_intro {
                self.notices.push(format!(
                    "{}: no one-time keys published; this first message has reduced forward secrecy",
                    hex_encode(&record.account_id[..8])
                ));
            }
            None
        };
        let intro = one_time.as_ref().unwrap_or(&device.kem_pk);
        let mut pk_bytes = Vec::with_capacity(intro.pk_x.len() + intro.pk_ml.len());
        pk_bytes.extend_from_slice(&intro.pk_x);
        pk_bytes.extend_from_slice(&intro.pk_ml);
        let intro_pk = pamp::crypto::KemPublicKey::from_bytes(&pk_bytes)?;
        let (ss_intro, ct_raw) = pamp::crypto::kem_encapsulate(&intro_pk)?;
        let mut ct_x = [0u8; 56];
        ct_x.copy_from_slice(&ct_raw[..56]);
        let hybrid_ct = pamp::HybridKemCt {
            ct_x,
            ct_ml: ct_raw[56..].to_vec(),
        };

        // The session, and my ratchet KEM offer for later rekeys.
        self.open_session(&peer, &ss_intro, &[0u8; 32])?;
        let (ratchet_sk, ratchet_pk) = pamp::crypto::kem_keygen()?;
        let ratchet_seed = ratchet_sk.to_seed();

        // Register my session mailbox and issue the peer a deposit
        // capability, announced with my epoch (relay draft, "The first
        // message and the reply path").
        // With no home (a first message by envelope file or BLE), the
        // announcement names no home: replies come back by the same
        // kind of bearer, under the epoch-0 offline tokens both sides
        // derive from the session.
        let my_pairs = match transport {
            Some(t) => {
                self.register_session_mailbox(&peer, t)?;
                self.issue_home_caps(&peer, t)?
            }
            None => Vec::new(),
        };
        {
            let session = self
                .sessions
                .get_mut(&peer.key())
                .ok_or_else(|| Error::NotFound("no session".into()))?;
            let k_root: [u8; 64] = hex_decode(&session.k_root)?
                .try_into()
                .map_err(|_| Error::Crypto("root key size".into()))?;
            session.ratchet_seed = Some(hex_encode(&ratchet_seed));
            session.peer_mailbox_key = Some(hex_encode(&pamp::mailbox_key_epoch0(&k_root)));
            session.peer_deposit_cap = None;
            session.peer_epoch = Some(0);
        }
        let session = self
            .sessions
            .get(&peer.key())
            .ok_or_else(|| Error::NotFound("no session".into()))?;
        let k_root: [u8; 64] = hex_decode(&session.k_root)?
            .try_into()
            .map_err(|_| Error::Crypto("root key size".into()))?;
        let announcement = pamp::EpochAnnouncement {
            epoch: 0,
            mailbox_key: pamp::mailbox_key_epoch0(&k_root),
            homes: my_pairs.clone(),
        };
        let me = self.identity.account_bytes()?;
        let device = self.identity.device_bytes()?;
        let init = pamp::SessionInit {
            account_id: me,
            device_id: device,
            hybrid_kem_ct: hybrid_ct,
            ratchet_pk: pamp::HybridKemPk {
                pk_x: ratchet_pk.x,
                pk_ml: ratchet_pk.ml,
            },
            psk_commit: None,
            profile_id: 1,
            epoch_announcement: Some(announcement),
        };

        // Seal the text under the new session and wrap it with the
        // handshake map.
        // The whole first-message container fills its bucket: the
        // session-init map is overhead around the sealed body (a sealed
        // body of 256 bytes or more takes a three-byte length header).
        let empty = pamp::FirstMessage {
            init: init.clone(),
            sealed: Vec::new(),
        };
        self.pad_overhead = empty.encode()?.len() + 2;
        let sealed = self.seal_content(&peer, content);
        self.pad_overhead = 0;
        let envelope = sealed?;
        let fm = pamp::FirstMessage {
            init,
            sealed: envelope.body,
        };
        let intro_token = record
            .homes
            .first()
            .ok_or_else(|| Error::NotFound("no home in the contact pack".into()))?
            .intro_mailbox_token;
        let body = fm.encode()?;
        let env = pamp::Envelope {
            mailbox_token: intro_token,
            size_class: size_class(body.len()),
            time_class: 0,
            body: body.clone(),
        };
        Ok(env)
    }

    fn send_first_to_device(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        device: &pamp::DeviceEntry,
        content: pamp::Content,
        transport: &dyn Transport,
    ) -> Result<DepositAck> {
        let env = self.build_first(record, device, content, Some(transport))?;
        let intro_token = env.mailbox_token;
        let body = env.body.clone();
        let req = pamp::DepositRequest {
            mailbox_token: intro_token,
            capability: None,
            envelope: env.clone(),
        };
        let cap = pamp::intro_cap(&code.intro_secret);
        let ack = transport.deposit(&req, &cap)?;
        self.verify_home_ack(&ack, &env.body, &intro_token)?;
        if !ack.sig.is_empty() {
            let pk = hex_decode(self.pinned_home_key.as_deref().unwrap_or_default())?;
            self.note_receipt(&pk, &intro_token, ack.seq, &env.body)?;
        }
        // The first message also deposits to the record's second home,
        // when it names one, under that home's intro token.
        if let (Some(tb), Some(home_b)) = (self.second_transport(), record.homes.get(1)) {
            if let Ok(id_b) = self.ensure_second_pin(&tb) {
                let intro_b = home_b.intro_mailbox_token;
                let mut env_b = env.clone();
                env_b.mailbox_token = intro_b;
                env_b.body = body.clone();
                let req_b = pamp::DepositRequest {
                    mailbox_token: intro_b,
                    capability: None,
                    envelope: env_b.clone(),
                };
                if let Ok(ack_b) = crate::transport::Transport::deposit(&tb, &req_b, &cap) {
                    if let Some(pin) = self.second_home_key.clone() {
                        if let Ok(pk_bytes) = hex_decode(&pin) {
                            let _ = verify_offline(&pk_bytes, &ack_b, &env_b.body, &intro_b);
                        }
                    }
                }
                let _ = id_b;
            }
        }

        // Delivered: pop the queued envelope.
        self.outbox.pop();
        self.save()?;
        Ok(ack)
    }

    /// Fetches the intro mailbox, accepts every first-contact message
    /// and opens the sessions they establish (relay draft, "Intro
    /// mailbox"). The peer's epoch announcement is stored, so replies
    /// go to their session mailbox with the capability it issued.
    /// Returns `(sender, text)` for each accepted first message.
    /// Takes one first message (a `FirstMessage` container under one of
    /// this account's intro tokens), whatever bearer carried it: opens
    /// the session it establishes and stores the content. `None` when
    /// the session exists already (a duplicate from the second home or
    /// a re-read file) or the message was sealed to another device of
    /// this account. Returns the sender and, for a text, the text.
    fn take_first_message(
        &mut self,
        envelope: &pamp::Envelope,
    ) -> Result<Option<(PeerDevice, Option<String>)>> {
        let fm = pamp::FirstMessage::decode(&envelope.body)?;
        let sender = PeerDevice::new(fm.init.account_id, fm.init.device_id);
        // A second home returns the same first message again. A
        // session it would establish already exists, so this is
        // the duplicate: acknowledge it and move on.
        if self.sessions.contains_key(&sender.key()) {
            return Ok(None);
        }
        // Decapsulate with this device's KEM key, then with each key
        // of its one-time spool: the sender may have used one (core
        // draft, "One-time prekey spool"). Which key opens the sealed
        // content is the answer; the init names none (pinned for -01).
        let mut ct = Vec::with_capacity(
            fm.init.hybrid_kem_ct.ct_x.len() + fm.init.hybrid_kem_ct.ct_ml.len(),
        );
        ct.extend_from_slice(&fm.init.hybrid_kem_ct.ct_x);
        ct.extend_from_slice(&fm.init.hybrid_kem_ct.ct_ml);
        let mut candidates: Vec<(Option<u64>, pamp::crypto::KemSecretKey)> =
            vec![(None, self.identity.device_kem_secret()?)];
        for (id, seed, _) in &self.spool {
            if let Ok(sk) = pamp::crypto::KemSecretKey::from_seed(&hex_decode(seed)?) {
                candidates.push((Some(*id), sk));
            }
        }
        let mut opened: Option<(Option<u64>, pamp::Content)> = None;
        for (key_id, sk) in candidates {
            let ss_intro = pamp::crypto::kem_decapsulate(&sk, &ct)?;
            self.open_session(&sender, &ss_intro, &[0u8; 32])?;
            {
                let session = self
                    .sessions
                    .get_mut(&sender.key())
                    .ok_or_else(|| Error::NotFound("no session".into()))?;
                let mut pk_bytes = Vec::with_capacity(
                    fm.init.ratchet_pk.pk_x.len() + fm.init.ratchet_pk.pk_ml.len(),
                );
                pk_bytes.extend_from_slice(&fm.init.ratchet_pk.pk_x);
                pk_bytes.extend_from_slice(&fm.init.ratchet_pk.pk_ml);
                session.peer_ratchet_pk = Some(hex_encode(&pk_bytes));
                if let Some(ann) = &fm.init.epoch_announcement {
                    session.peer_mailbox_key = Some(hex_encode(&ann.mailbox_key));
                    session.peer_epoch = Some(ann.epoch);
                    if let Some((_, cap)) = ann.homes.first() {
                        session.peer_deposit_cap = Some(hex_encode(cap));
                    }
                    session.peer_home_caps = ann
                        .homes
                        .iter()
                        .map(|(id, cap)| (hex_encode(id), hex_encode(cap)))
                        .collect();
                }
            }
            let mut env = envelope.clone();
            env.body = fm.sealed.clone();
            match self.open_envelope(&sender, &env) {
                Ok(content) => {
                    opened = Some((key_id, content));
                    break;
                }
                // Not this key (the KEM's implicit rejection gave a
                // secret that opens nothing): try the next.
                Err(_) => {
                    self.sessions.remove(&sender.key());
                }
            }
        }
        let Some((used, content)) = opened else {
            // Sealed to another device of this account.
            return Ok(None);
        };
        if let Some(id) = used {
            // A one-time key is used once: it leaves the published
            // spool, and its secret goes a day later.
            let now = now_secs();
            for e in self.spool.iter_mut() {
                if e.0 == id && e.2.is_none() {
                    e.2 = Some(now);
                }
            }
        }
        self.messages.push(StoredMessage {
            peer: hex_encode(&sender.account),
            direction: "in".into(),
            content_type: content.content_type,
            payload_hex: hex_encode(&content.payload),
            at: now_secs(),
            parent_id: content.parent_id,
            envelope_hash: self.last_opened.take().unwrap_or_default(),
        });
        let text = (content.content_type == 1)
            .then(|| String::from_utf8(content.payload.clone()).ok())
            .flatten();
        Ok(Some((sender, text)))
    }

    pub fn receive_intro(&mut self, transport: &dyn Transport) -> Result<Vec<(AccountId, String)>> {
        self.ensure_home_pin(transport)?;
        let token = self.intro_mailbox_token()?;
        let req = pamp::FetchRequest {
            mailbox_token: token,
            capability: None,
            from_counter: 0,
        };
        let dev = self.device_capability()?;
        let mut out = Vec::new();
        let mut accepted: Vec<PeerDevice> = Vec::new();
        let resp = transport.fetch(&req, &dev)?;
        let mut firsts = resp.envelopes.clone();
        // The second home's intro mailbox, when one is configured.
        if let Some(tb) = self.second_transport() {
            if let Ok(id_b) = self.ensure_second_pin(&tb) {
                let _ = id_b;
                if let Ok(record) = self.my_locator_record() {
                    if let Some(home_b) = record.homes.get(1) {
                        let req_b = pamp::FetchRequest {
                            mailbox_token: home_b.intro_mailbox_token,
                            capability: None,
                            from_counter: 0,
                        };
                        if let Ok(resp_b) = crate::transport::Transport::fetch(&tb, &req_b, &dev) {
                            for f in resp_b.envelopes {
                                firsts.push(f);
                            }
                        }
                    }
                }
            }
        }
        let resp = crate::transport::FetchResponse {
            envelopes: firsts,
            next_cursor: 0,
        };
        for fetched in resp.envelopes {
            if let Some((sender, text)) = self.take_first_message(&fetched.envelope)? {
                accepted.push(sender);
                if let Some(text) = text {
                    out.push((sender.account, text));
                }
            }
            transport.ack(&token, &dev, fetched.seq)?;
            self.log_ack(self.pinned_home_id().ok(), &token, fetched.seq);
        }
        // The reply path: each accepted sender gets this side's epoch-0
        // announcement back, so their replies deposit to this
        // mailbox with the capability it names (relay draft, "The
        // first message and the reply path").
        for sender in accepted {
            // The sender's record, through the log by its account's
            // public label: its device signers (to attribute envelope
            // files and signed rooms) and the cached locator a client
            // keeps for every contact (locator draft: "A client MUST
            // cache the last locator and both homes it saw for every
            // contact"). Best effort: a sender whose home is not ours
            // has no record in this log.
            if sender.account != self.account_id()? {
                if let Ok(Some(record)) = self.lookup_account(&sender.account, transport) {
                    let _ = self.learn_peer_signers(&record);
                    let key = hex_encode(&record.account_id);
                    let code = self
                        .contact_packs
                        .get(&key)
                        .map(|(_, c)| c.clone())
                        .unwrap_or_default();
                    self.contact_packs
                        .insert(key, (hex_encode(&record.encode()?), code));
                }
            }
            self.announce_session(&sender, transport)?;
            // The new contact gets this account's BLE secret (BLE draft,
            // "Discovery"); this account's own devices hold it already.
            if Some(sender.account) != self.account_id().ok() {
                if let Ok(cap) = self.peer_device_capability(&sender) {
                    let _ = self.send_bearer_secret_to(&sender, transport, &cap);
                }
            }
        }
        self.save()?;
        Ok(out)
    }

    /// Stores a peer's epoch announcement: its mailbox key and epoch,
    /// and the deposit capabilities of its homes.
    pub(crate) fn apply_peer_announcement(
        &mut self,
        peer: &PeerDevice,
        ann: &pamp::EpochAnnouncement,
    ) {
        if let Some(session) = self.sessions.get_mut(&peer.key()) {
            session.peer_mailbox_key = Some(hex_encode(&ann.mailbox_key));
            session.peer_epoch = Some(ann.epoch);
            if let Some((_, cap)) = ann.homes.first() {
                session.peer_deposit_cap = Some(hex_encode(cap));
            }
            session.peer_home_caps = ann
                .homes
                .iter()
                .map(|(id, cap)| (hex_encode(id), hex_encode(cap)))
                .collect();
        }
    }

    /// Registers this side's mailbox for the session with `peer` at its
    /// home, issues the peer a deposit capability, and announces the
    /// epoch over the session, so replies deposit to this mailbox (relay
    /// draft, "The first message and the reply path"). Used wherever a
    /// session starts: a first message, and the PSK session of pairing
    /// (core draft, "Pairing flow" step 7).
    pub(crate) fn announce_session(
        &mut self,
        peer: &PeerDevice,
        transport: &dyn Transport,
    ) -> Result<()> {
        self.register_session_mailbox(peer, transport)?;
        let pairs = self.issue_home_caps(peer, transport)?;
        let session = self
            .sessions
            .get(&peer.key())
            .ok_or_else(|| Error::NotFound("no session".into()))?;
        let k_root: [u8; 64] = hex_decode(&session.k_root)?
            .try_into()
            .map_err(|_| Error::Crypto("root key size".into()))?;
        let announcement = pamp::EpochAnnouncement {
            epoch: 0,
            mailbox_key: pamp::mailbox_key_epoch0(&k_root),
            homes: pairs,
        };
        let sender_cap = self.peer_device_capability(peer)?;
        self.save()?;
        self.send_with_device(peer, 20, &announcement.encode()?, 0, transport, &sender_cap)?;
        Ok(())
    }

    /// The deposit capability the peer issued for their mailbox, from
    /// their epoch announcement: the capability replies deposit with.
    pub fn peer_deposit_capability(&self, account: &AccountId) -> Result<[u8; 32]> {
        self.peer_devices(account)
            .iter()
            .find_map(|d| self.peer_device_capability(d).ok())
            .ok_or_else(|| Error::NotFound("the peer issued no deposit capability".into()))
    }

    /// The deposit capability one peer device issued, from its epoch
    /// announcement.
    pub fn peer_device_capability(&self, peer: &PeerDevice) -> Result<[u8; 32]> {
        let session = self.session_of(peer)?;
        let hex = session
            .peer_deposit_cap
            .as_ref()
            .ok_or_else(|| Error::NotFound("the peer issued no deposit capability".into()))?;
        hex_decode(hex)?
            .try_into()
            .map_err(|_| Error::Crypto("capability size".into()))
    }

    /// The deposit request for a queued envelope. The mailbox token is the
    /// same one the envelope carries, so an ack can find it again.
    pub fn deposit_request(&self, item: &OutboxItem) -> Result<DepositRequest> {
        let peer = PeerDevice::from_key(&item.peer)?;
        let mut envelope = Envelope::decode(&hex_decode(&item.envelope_hex)?)?;
        let token = self.peer_mailbox_token(&peer)?;
        envelope.mailbox_token = token;
        // The HTTPS binding carries the capability in the header only.
        Ok(DepositRequest {
            mailbox_token: token,
            capability: None,
            envelope,
        })
    }

    /// A fetch request for the mailbox this device shares with `peer`.
    /// Each peer has its own token, so one sender cannot fill, read or
    /// acknowledge another sender's queue.
    pub fn fetch_request(&self, peer: &PeerDevice, from_counter: u64) -> Result<FetchRequest> {
        let token = self
            .my_mailbox_tokens(peer)?
            .first()
            .copied()
            .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
        Ok(FetchRequest {
            mailbox_token: token,
            // The HTTPS binding carries the capability in the header only.
            capability: None,
            from_counter,
        })
    }

    /// The account's sync secret, made on first use and shared with
    /// every device at pairing (devices draft, "Sync blob").
    pub fn sync_secret(&mut self) -> Result<[u8; 32]> {
        if let Some(h) = &self.sync_secret {
            return hex_decode(h)?
                .try_into()
                .map_err(|_| Error::Crypto("sync secret size".into()));
        }
        let mut s = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut s);
        self.sync_secret = Some(hex_encode(&s));
        self.save()?;
        Ok(s)
    }

    /// Adds another device of this account to the roster this client
    /// signs (pairing).
    pub fn add_own_device(&mut self, entry: pamp::DeviceEntry) -> Result<()> {
        let hex = hex_encode(&pamp::cbor::encode(&entry.to_value())?);
        if !self.own_devices.contains(&hex) {
            self.own_devices.push(hex);
            self.save()?;
        }
        Ok(())
    }

    /// A client for a device that paired into an account (pairing
    /// module): its identity, the account's record and intro secret, its
    /// device capability and the sync secret. Other devices' roster
    /// entries come from the record.
    pub(crate) fn from_pairing(
        config: Config,
        identity: Identity,
        record: &pamp::LocatorRecord,
        intro_secret: &[u8],
        device_cap: [u8; 32],
        sync_secret: [u8; 32],
    ) -> Result<Self> {
        let homes = config.homes.clone();
        let me = identity.device_bytes()?;
        let mut own = Vec::new();
        for d in &record.roster.devices {
            if d.device_id != me {
                own.push(hex_encode(&pamp::cbor::encode(&d.to_value())?));
            }
        }
        let mut client = Client::join_with_identity(config, identity)?;
        client.homes = homes;
        client.my_locator = Some(hex_encode(&record.encode()?));
        client.intro_secret = Some(hex_encode(intro_secret));
        client.device_capability = Some(hex_encode(&device_cap));
        client.sync_secret = Some(hex_encode(&sync_secret));
        client.own_devices = own;
        client.save()?;
        Ok(client)
    }

    /// This device as another device addresses it: account and device id.
    pub fn as_peer(&self) -> Result<PeerDevice> {
        Ok(PeerDevice::new(
            self.identity.account_bytes()?,
            self.identity.device_bytes()?,
        ))
    }

    /// This device's account id.
    pub fn account_id(&self) -> Result<AccountId> {
        self.identity.account_bytes()
    }

    /// Adds or replaces a contact.
    pub fn add_contact(&mut self, contact: Contact) -> Result<()> {
        self.contacts.insert(contact.account_id.clone(), contact);
        self.save()
    }

    /// The local address book.
    pub fn contacts(&self) -> &BTreeMap<String, Contact> {
        &self.contacts
    }

    /// Seals one content item and deposits it at the relay.
    pub fn send_content(
        &mut self,
        peer: &AccountId,
        content_type: u64,
        payload: &[u8],
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_with(peer, content_type, payload, 0, transport, capability)
    }

    /// Seals one content item with a parent message and deposits it.
    pub fn send_with(
        &mut self,
        peer: &AccountId,
        content_type: u64,
        payload: &[u8],
        parent_id: u64,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        // Per-device sessions: one sealed copy per device session with
        // this account, each under that device's deposit capability
        // (the `capability` argument stands in for a session that has
        // none yet).
        let devices = self.peer_devices(peer);
        if devices.is_empty() {
            return Err(Error::NotFound("no session with this peer".into()));
        }
        let mut first: Option<DepositAck> = None;
        let mut last_err = None;
        for d in devices {
            let cap = self
                .peer_device_capability(&d)
                .map(|c| c.to_vec())
                .unwrap_or_else(|_| capability.to_vec());
            match self.send_with_device(&d, content_type, payload, parent_id, transport, &cap) {
                Ok(ack) => {
                    first.get_or_insert(ack);
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(ack) = first else {
            return Err(last_err.unwrap_or_else(|| Error::NotFound("no device took it".into())));
        };
        self.messages.push(StoredMessage {
            peer: hex_encode(peer),
            direction: "out".into(),
            content_type,
            payload_hex: hex_encode(payload),
            at: now_secs(),
            parent_id,
            envelope_hash: String::new(),
        });
        self.save()?;
        self.sync_sent(peer, content_type, payload, parent_id, transport);
        Ok(ack)
    }

    /// Sends a transcript of a message this device sent to `peer` to
    /// every other device of this account (content type 22, over each
    /// own-device session), so all of them show it. Best effort: a
    /// device that misses one still has every message it received.
    /// Control items (receipts, typing, announcements) are not copied.
    fn sync_sent(
        &mut self,
        peer: &AccountId,
        content_type: u64,
        payload: &[u8],
        parent_id: u64,
        transport: &dyn Transport,
    ) {
        let Ok(me) = self.account_id() else { return };
        if *peer == me || matches!(content_type, 12 | 13 | 14 | 20 | 21 | 22) {
            return;
        }
        let item = pamp::cbor::Value::Map(vec![
            (
                pamp::cbor::Value::Uint(1),
                pamp::cbor::Value::Bytes(peer.to_vec()),
            ),
            (
                pamp::cbor::Value::Uint(2),
                pamp::cbor::Value::Uint(content_type),
            ),
            (
                pamp::cbor::Value::Uint(3),
                pamp::cbor::Value::Bytes(payload.to_vec()),
            ),
            (
                pamp::cbor::Value::Uint(4),
                pamp::cbor::Value::Uint(parent_id),
            ),
        ]);
        let Ok(bytes) = pamp::cbor::encode(&item) else {
            return;
        };
        for d in self.peer_devices(&me) {
            if let Ok(cap) = self.peer_device_capability(&d) {
                let _ = self.send_with_device(&d, 22, &bytes, 0, transport, &cap);
            }
        }
    }

    /// The spool as published: unused keys, topped up to [`SPOOL_SIZE`];
    /// used keys whose day of grace has passed are erased.
    fn refresh_spool(&mut self) -> Result<Vec<pamp::OneTimeKem>> {
        let now = now_secs();
        self.spool
            .retain(|(_, _, used)| used.is_none_or(|t| now.saturating_sub(t) < 86_400));
        let mut next = self.spool.iter().map(|e| e.0).max().map_or(1, |m| m + 1);
        while self.spool.iter().filter(|e| e.2.is_none()).count() < SPOOL_SIZE {
            let (sk, _) = pamp::crypto::kem_keygen()?;
            self.spool.push((next, hex_encode(&sk.to_seed()), None));
            next += 1;
        }
        let mut out = Vec::new();
        for (id, seed, used) in &self.spool {
            if used.is_none() {
                let pk = pamp::crypto::KemSecretKey::from_seed(&hex_decode(seed)?)?.public();
                out.push(pamp::OneTimeKem {
                    key_id: *id,
                    kem_pk: pamp::HybridKemPk {
                        pk_x: pk.x,
                        pk_ml: pk.ml,
                    },
                });
            }
        }
        Ok(out)
    }

    /// Whether the published spool is low: half of it or more used. The
    /// owning device then republishes its record ("Clients MUST keep the
    /// spool full").
    pub fn spool_low(&self) -> bool {
        let Ok(record) = self.my_locator_record() else {
            return false;
        };
        let published: Vec<u64> = record.intro_key.one_time.iter().map(|k| k.key_id).collect();
        let used = self
            .spool
            .iter()
            .filter(|e| e.2.is_some() && published.contains(&e.0))
            .count();
        !published.is_empty() && used * 2 >= published.len()
    }

    /// A warning when this account's published spool is empty ("MUST warn
    /// when it is empty"): first messages then rest on the intro key alone.
    pub fn spool_warning(&self) -> Option<String> {
        let record = self.my_locator_record().ok()?;
        record.intro_key.one_time.is_empty().then(|| {
            "no one-time keys are published: first messages to you have reduced forward secrecy until the record is republished".to_string()
        })
    }

    /// Republishes this account's record to refill the spool, root- or
    /// device-signed; the homes, contact token and intro key stay.
    pub fn refill_spool(
        &mut self,
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<()> {
        let current = self.my_locator_record()?;
        match authority {
            Some(a) => {
                self.locator_with_homes(a, current.version + 1, current.homes.clone())?;
            }
            None => {
                self.locator_by_device(current.version + 1, current.homes.clone())?;
            }
        }
        self.publish_locator(transport)?;
        Ok(())
    }

    /// Sends this device's message history to another device of this
    /// account (devices draft, "Joining": the user chooses none, the last
    /// 30 days, or everything; history never travels through a stored
    /// relay blob, so it goes over the two devices' own session as
    /// transcripts, type 22, with fields 5 and 6). `since` is a Unix time;
    /// 0 sends everything. Returns how many messages went.
    pub fn send_history(
        &mut self,
        device: &[u8; 16],
        since: u64,
        transport: &dyn Transport,
    ) -> Result<usize> {
        let me = self.account_id()?;
        let to = PeerDevice::new(me, *device);
        let cap = self.peer_device_capability(&to)?;
        let items: Vec<StoredMessage> = self
            .messages
            .iter()
            .filter(|m| m.at >= since)
            .filter(|m| !matches!(m.content_type, 12 | 13 | 14 | 20 | 21 | 22))
            .filter(|m| m.peer != hex_encode(&me))
            .cloned()
            .collect();
        let mut sent = 0;
        for m in items {
            let Ok(peer) = hex_decode(&m.peer) else {
                continue;
            };
            let item = pamp::cbor::Value::Map(vec![
                (pamp::cbor::Value::Uint(1), pamp::cbor::Value::Bytes(peer)),
                (
                    pamp::cbor::Value::Uint(2),
                    pamp::cbor::Value::Uint(m.content_type),
                ),
                (
                    pamp::cbor::Value::Uint(3),
                    pamp::cbor::Value::Bytes(m.payload()),
                ),
                (
                    pamp::cbor::Value::Uint(4),
                    pamp::cbor::Value::Uint(m.parent_id),
                ),
                (
                    pamp::cbor::Value::Uint(5),
                    pamp::cbor::Value::Uint(u64::from(m.direction == "in")),
                ),
                (pamp::cbor::Value::Uint(6), pamp::cbor::Value::Uint(m.at)),
            ]);
            let bytes = pamp::cbor::encode(&item)?;
            self.send_with_device(&to, 22, &bytes, 0, transport, &cap)?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Owes a paired device its history from `since` (0: everything);
    /// it goes once that device's session can take it.
    pub fn owe_history(&mut self, device: &[u8; 16], since: u64) -> Result<()> {
        self.pending_history = Some((hex_encode(device), since));
        self.save()
    }

    fn flush_history(&mut self, transport: &dyn Transport) {
        let Some((dev_hex, since)) = self.pending_history.clone() else {
            return;
        };
        let Ok(dev) = hex_decode(&dev_hex) else {
            return;
        };
        let Ok(dev): std::result::Result<[u8; 16], _> = dev.try_into() else {
            return;
        };
        let Ok(me) = self.account_id() else { return };
        if self
            .peer_device_capability(&PeerDevice::new(me, dev))
            .is_err()
        {
            return;
        }
        if self.send_history(&dev, since, transport).is_ok() {
            self.pending_history = None;
            let _ = self.save();
        }
    }

    /// Reads this account's other devices: the transcripts of what they
    /// sent, stored as this account's outgoing messages and queued in
    /// [`Self::synced_sent`]. Returns how many arrived.
    pub fn receive_own(&mut self, transport: &dyn Transport) -> Result<usize> {
        let me = self.account_id()?;
        let dev = self.device_capability()?;
        let before = self.synced_sent.len();
        self.receive_from(&me, transport, &dev)?;
        Ok(self.synced_sent.len() - before)
    }

    /// Stores a sent transcript from one of this account's own devices.
    /// Transcripts from any other account are ignored.
    fn take_transcript(&mut self, from: &PeerDevice, content: &pamp::Content) {
        let Ok(me) = self.account_id() else { return };
        if from.account != me {
            return;
        }
        let Ok(v) = pamp::cbor::decode(&content.payload) else {
            return;
        };
        let Ok(mut r) = pamp::cbor::MapReader::new(&v, "sent transcript") else {
            return;
        };
        let (Ok(peer), Ok(ct), Ok(payload), Ok(parent)) = (
            r.fixed::<48>(1),
            r.uint(2),
            r.bytes(3).map(<[u8]>::to_vec),
            r.uint(4),
        ) else {
            return;
        };
        // History transfer (pinned for -01): field 5 is the direction, 0
        // sent (the default) or 1 received, and field 6 the original
        // time.
        let (Ok(incoming), Ok(at)) = (r.opt_uint(5), r.opt_uint(6)) else {
            return;
        };
        if r.finish().is_err() {
            return;
        }
        let incoming = incoming == Some(1);
        let entry = StoredMessage {
            peer: hex_encode(&peer),
            direction: if incoming { "in" } else { "out" }.into(),
            content_type: ct,
            payload_hex: hex_encode(&payload),
            at: at.unwrap_or_else(now_secs),
            parent_id: parent,
            envelope_hash: String::new(),
        };
        // A transfer may repeat what this device already holds, under
        // this device's own receive time: the same message within five
        // minutes is the same message.
        if self.messages.iter().any(|m| {
            m.peer == entry.peer
                && m.direction == entry.direction
                && m.content_type == entry.content_type
                && m.at.abs_diff(entry.at) <= 300
                && m.payload_hex == entry.payload_hex
        }) {
            return;
        }
        self.messages.push(entry);
        if ct == 1 {
            if let Ok(text) = String::from_utf8(payload) {
                if incoming {
                    self.synced_received.push((peer, text));
                } else {
                    self.synced_sent.push((peer, text));
                }
            }
        }
    }

    /// Looks this account's own record up through the log and acts on a
    /// staged update (locator draft, "Staged updates and the veto
    /// window"): one this device authored is reported as pending; one it
    /// did not author is vetoed at once, by publishing a higher version
    /// that restates the record in force, root-signed when `authority` is
    /// given and device-signed otherwise. Returns what happened, if
    /// anything, for the interface to show.
    pub fn check_own_record(
        &mut self,
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<Option<String>> {
        let code = self.contact_code()?;
        let found = self.lookup(&code, transport)?;
        let Some(staged) = found.staged else {
            return Ok(None);
        };
        let mine = self
            .my_locator_record()
            .is_ok_and(|r| r.signed_bytes().ok() == staged.signed_bytes().ok());
        if mine {
            return Ok(Some(
                "your locator change is pending (it takes effect after the veto window)".into(),
            ));
        }
        // The veto: the record in force, restated at a higher version,
        // effective at once (its homes and intro key are the ones in
        // force, so a device-signed veto is not itself staged).
        let in_force = found.record.clone();
        self.my_locator = Some(hex_encode(&in_force.encode()?));
        let version = staged.version + 1;
        match authority {
            Some(a) => self.locator_with_homes(a, version, in_force.homes.clone())?,
            None => self.locator_by_device(version, in_force.homes.clone())?,
        };
        self.publish_locator(transport)?;
        let line = format!(
            "vetoed a locator change this device did not make (version {})",
            staged.version
        );
        self.notices.push(line.clone());
        Ok(Some(line))
    }

    /// The rekey timer (core draft, "Healing triggers" 3): every session
    /// whose day limit has passed gets a rekey now, riding a typing-stopped
    /// item (content type 13), even if nothing else is sent. Returns how
    /// many sessions were rekeyed. Call it on the client's schedule.
    pub fn heal_due(&mut self, transport: &dyn Transport) -> Result<usize> {
        let days = self.bearer_capabilities().rekey_days.unwrap_or(7);
        let now = now_secs();
        let due: Vec<PeerDevice> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.saturating_sub(s.last_rekey_at) > days * 86_400)
            .filter_map(|(k, _)| PeerDevice::from_key(k).ok())
            .collect();
        let stopped = pamp::cbor::encode(&pamp::cbor::Value::Map(vec![(
            pamp::cbor::Value::Uint(1),
            pamp::cbor::Value::Bool(false),
        )]))?;
        let mut n = 0;
        for d in due {
            let Ok(cap) = self.peer_device_capability(&d) else {
                continue;
            };
            if self
                .send_with_device(&d, 13, &stopped, 0, transport, &cap)
                .is_ok()
            {
                n += 1;
            }
        }
        Ok(n)
    }

    /// Reports a received 1:1 message to the account that sent it (content
    /// draft, "Abuse reporting", type 19): the sealed envelope verbatim
    /// and its franking tag go to that account's own devices. `index` is
    /// the message's position in [`Client::messages`].
    pub fn report_message(
        &mut self,
        index: usize,
        transport: &dyn Transport,
    ) -> Result<DepositAck> {
        let m = self
            .messages
            .get(index)
            .cloned()
            .ok_or_else(|| Error::NotFound("no such message".into()))?;
        if m.direction != "in" || m.envelope_hash.is_empty() {
            return Err(Error::NotFound(
                "only a received 1:1 message can be reported (rooms have no franking key)".into(),
            ));
        }
        let (_, env, tag) = self
            .franked_recv
            .iter()
            .find(|(h, _, _)| *h == m.envelope_hash)
            .cloned()
            .ok_or_else(|| Error::NotFound("the envelope is no longer kept".into()))?;
        let report = pamp::AbuseReport {
            envelope: hex_decode(&env)?,
            tag: hex_decode(&tag)?
                .try_into()
                .map_err(|_| Error::Crypto("franking tag size".into()))?,
        };
        let peer: AccountId = hex_decode(&m.peer)?
            .try_into()
            .map_err(|_| Error::Crypto("account id size".into()))?;
        let cap = self.peer_deposit_capability(&peer).unwrap_or([0u8; 32]);
        self.send_with(&peer, 19, &report.encode()?, 0, transport, &cap)
    }

    /// Checks an abuse report against this device's own log of sent
    /// envelopes. A match is surfaced as "the recipient reports this
    /// message", and as no more: the tag proves nothing a recipient
    /// could not have computed (ABUSE-1).
    fn take_abuse_report(&mut self, from: &PeerDevice, payload: &[u8]) {
        let Ok(report) = pamp::AbuseReport::decode(payload) else {
            self.log_protocol(format!("a malformed abuse report from {}", from.key()));
            return;
        };
        let hash = envelope_hash(&report.envelope);
        let held = self
            .franked_sent
            .iter()
            .find(|(h, _)| *h == hash)
            .and_then(|(_, t)| hex_decode(t).ok());
        let who = hex_encode(&from.account[..8]);
        match held {
            Some(t) if constant_time_eq(&t, &report.tag) => self.notices.push(format!(
                "{who} reports a message this device sent (the recipient reports it; this is not proof of authorship)"
            )),
            Some(_) => self
                .notices
                .push(format!("{who} sent an abuse report whose tag does not match this device's log")),
            None => self.notices.push(format!(
                "{who} sent an abuse report for a message this device does not keep"
            )),
        }
    }

    /// Takes a push wake-up (https draft, "Push wake-up"). A wake-up is
    /// content-free: one that carries any data is a protocol violation
    /// and is logged, and its data is ignored. Either way the client then
    /// fetches; a push never replaces the fetch.
    pub fn take_wakeup(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.log_protocol(format!(
                "protocol violation: a push wake-up carried {} bytes of data; ignored",
                data.len()
            ));
        }
    }

    /// Gossips this client's newest head of its first home's log to every
    /// contact whose record names the same first home (locator draft,
    /// "In-band gossip"; the kt-head item names no log, so pinned for
    /// -01: it is the log of the sender's first home). Returns how many
    /// contacts it went to.
    pub fn gossip_heads(&mut self, transport: &dyn Transport) -> Result<usize> {
        let home = self.pinned_home_id()?;
        let Some((size, root_hex)) = self.kt_heads.get(&hex_encode(&home)).cloned() else {
            return Ok(0);
        };
        let root = hex_decode(&root_hex)?;
        let item = pamp::cbor::encode(&pamp::cbor::Value::Map(vec![
            (pamp::cbor::Value::Uint(1), pamp::cbor::Value::Uint(size)),
            (pamp::cbor::Value::Uint(2), pamp::cbor::Value::Bytes(root)),
        ]))?;
        let mut n = 0;
        let peers: Vec<AccountId> = self.peer_accounts();
        for peer in peers {
            if !self.shares_log(&peer, &home) {
                continue;
            }
            let cap = self.peer_deposit_capability(&peer).unwrap_or([0u8; 32]);
            if self.send_with(&peer, 17, &item, 0, transport, &cap).is_ok() {
                n += 1;
            }
        }
        Ok(n)
    }

    /// Whether `peer`'s first home is `home` (its record is cached from
    /// first contact; for this account's own devices, always).
    fn shares_log(&self, peer: &AccountId, home: &[u8; 32]) -> bool {
        if self.account_id().ok() == Some(*peer) {
            return true;
        }
        self.contact_packs
            .get(&hex_encode(peer))
            .and_then(|(rec, _)| hex_decode(rec).ok())
            .and_then(|b| pamp::LocatorRecord::decode(&b).ok())
            .is_some_and(|r| r.homes.first().is_some_and(|h| h.home_id == *home))
    }

    /// Compares gossiped heads with this client's (locator draft, "Split
    /// views"): same size and another root is equivocation, so the log
    /// is refused loudly and our head goes back as evidence; a larger
    /// head is proved by looking our own record up again (the lookup
    /// checks consistency); a smaller one gets ours in return.
    fn compare_gossip(&mut self, transport: &dyn Transport) {
        let pending: Vec<(AccountId, pamp::KtHead)> = self.gossip_in.drain(..).collect();
        let Ok(home) = self.pinned_home_id() else {
            return;
        };
        let home_hex = hex_encode(&home);
        for (peer, theirs) in pending {
            if !self.shares_log(&peer, &home) {
                continue;
            }
            let Some((size, root_hex)) = self.kt_heads.get(&home_hex).cloned() else {
                continue;
            };
            let ours_root = hex_decode(&root_hex).unwrap_or_default();
            if theirs.size == size && theirs.root.as_slice() != ours_root.as_slice() {
                if !self.refused_logs.contains(&home_hex) {
                    self.refused_logs.push(home_hex.clone());
                }
                self.notices.push(
                    "the transparency log equivocated: a contact holds another head of the same size; the log is refused"
                        .into(),
                );
                let _ = self.save();
                let _ = self.gossip_heads(transport);
            } else if theirs.size > size {
                if let Ok(code) = self.contact_code() {
                    if let Err(e) = self.lookup(&code, transport) {
                        self.notices.push(format!(
                            "a contact's newer log head could not be proved consistent: {e}"
                        ));
                    }
                }
            } else if theirs.size < size {
                let _ = self.gossip_heads(transport);
            }
        }
    }

    pub(crate) fn protocol_log_push(&mut self, line: String) {
        self.log_protocol(line);
    }

    pub(crate) fn log_protocol(&mut self, line: String) {
        self.protocol_log.push(line);
        let extra = self.protocol_log.len().saturating_sub(256);
        self.protocol_log.drain(..extra);
    }

    /// The device sessions this client has with an account.
    pub fn peer_devices(&self, account: &AccountId) -> Vec<PeerDevice> {
        let prefix = format!("{}.", hex_encode(account));
        self.sessions
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .filter_map(|k| PeerDevice::from_key(k).ok())
            .collect()
    }

    /// Every account this client has a session with.
    pub fn peer_accounts(&self) -> Vec<AccountId> {
        let mut out: Vec<AccountId> = self
            .sessions
            .keys()
            .filter_map(|k| PeerDevice::from_key(k).ok())
            .map(|d| d.account)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub(crate) fn send_with_device(
        &mut self,
        peer: &PeerDevice,
        content_type: u64,
        payload: &[u8],
        parent_id: u64,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        if self.revoked {
            return Err(Error::Crypto(
                "this device was revoked from its account and sends nothing".into(),
            ));
        }
        let content = pamp::Content {
            content_type,
            payload: payload.to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id,
            parent_author: None,
        };
        self.seal_content(peer, content)?;
        let item = self
            .outbox
            .last()
            .cloned()
            .ok_or_else(|| Error::NotFound("outbox".into()))?;
        // Pin the home's key, and refuse a home that differs from the
        // pin, before any ciphertext is deposited with it.
        self.ensure_home_pin(transport)?;
        let req = self.deposit_request(&item)?;
        let ack = transport.deposit(&req, capability)?;
        // Verify the home's signature before the send counts as sent. A pin
        // break leaves the message in the outbox so it can go to another
        // home.
        self.verify_home_ack(&ack, &req.envelope.body, &req.mailbox_token)?;
        if !ack.sig.is_empty() {
            let pk = hex_decode(self.pinned_home_key.as_deref().unwrap_or_default())?;
            self.note_receipt(&pk, &req.mailbox_token, ack.seq, &req.envelope.body)?;
        }
        // The second home: the same envelope under that home's token
        // and capability. A second-home failure costs latency, not
        // messages (relay draft, "Homes, two of them").
        if let Some(tb) = self.second_transport() {
            if let Ok(id_b) = self.ensure_second_pin(&tb) {
                if let Ok(token_b) = self.peer_mailbox_token_for(peer, &id_b) {
                    let mut wire = req.clone();
                    wire.mailbox_token = token_b;
                    wire.envelope.mailbox_token = token_b;
                    if let Some(cap_b) = self.peer_capability_for_home(peer, &id_b) {
                        if let Ok(ack_b) = crate::transport::Transport::deposit(&tb, &wire, &cap_b)
                        {
                            if let Some(pin) = self.second_home_key.clone() {
                                if let Ok(pk_bytes) = hex_decode(&pin) {
                                    if verify_offline(
                                        &pk_bytes,
                                        &ack_b,
                                        &wire.envelope.body,
                                        &token_b,
                                    ) && !ack_b.sig.is_empty()
                                    {
                                        let _ = self.note_receipt(
                                            &pk_bytes,
                                            &token_b,
                                            ack_b.seq,
                                            &wire.envelope.body,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        self.outbox.pop();
        self.save()?;
        Ok(ack)
    }

    /// Sends a reply to `parent_id`.
    pub fn send_reply(
        &mut self,
        peer: &AccountId,
        parent_id: u64,
        text: &str,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_with(peer, 4, text.as_bytes(), parent_id, transport, capability)
    }

    /// Edits a message. The payload is the new text.
    pub fn send_edit(
        &mut self,
        peer: &AccountId,
        target_id: u64,
        text: &str,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_with(peer, 5, text.as_bytes(), target_id, transport, capability)
    }

    /// Reacts to a message. The payload is the reaction text.
    pub fn send_reaction(
        &mut self,
        peer: &AccountId,
        target_id: u64,
        reaction: &str,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_with(
            peer,
            3,
            reaction.as_bytes(),
            target_id,
            transport,
            capability,
        )
    }

    /// Withdraws a message.
    pub fn withdraw(
        &mut self,
        peer: &AccountId,
        target_id: u64,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_with(peer, 6, &[], target_id, transport, capability)
    }

    /// Registers a push subscription and returns the wake-up token.
    pub fn subscribe_push(
        &self,
        endpoint: &str,
        keys: &[u8],
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<Vec<u8>> {
        transport.push_subscribe(endpoint, keys, capability)
    }

    /// Offers a 1:1 call to one peer device (calls draft, "Signalling"):
    /// field 4 names the media scheme (0 native frames, 1 SFrame) and
    /// field 5 the counter of the message carrying the offer, whose
    /// sending chain key is the call base returned here.
    #[allow(clippy::too_many_arguments)]
    pub fn call_offer(
        &mut self,
        peer: &PeerDevice,
        sdp: &str,
        candidates: &[Vec<u8>],
        media_scheme: u64,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<(DepositAck, pamp::calls::CallBase)> {
        let key = peer.key();
        let (counter, chain) = {
            let session = self
                .sessions
                .get(&key)
                .ok_or_else(|| Error::NotFound("no session with this peer device".into()))?;
            (session.send_counter, session.chain()?)
        };
        let call = pamp::CallControl {
            action: 0,
            sdp: sdp.to_string(),
            candidates: candidates.to_vec(),
            media_scheme: Some(media_scheme),
            chain_counter: Some(counter),
            rebase: None,
        };
        let base = pamp::calls::CallBase::one_to_one(&chain);
        let ack = self.send_with_device(peer, 15, &call.encode()?, 0, transport, capability)?;
        self.call_bases.insert(key, hex_encode(&base.0));
        self.save()?;
        Ok((ack, base))
    }

    /// The 1:1 call base agreed with a peer device by its latest offer.
    pub fn call_base(&self, peer: &PeerDevice) -> Option<pamp::calls::CallBase> {
        let b = hex_decode(self.call_bases.get(&peer.key())?).ok()?;
        Some(pamp::calls::CallBase(b.try_into().ok()?))
    }

    /// Replies to an offer: `answer` sends an answer with `sdp`, and
    /// otherwise a hangup. Either way the offer is no longer pending.
    pub fn reply_offer(
        &mut self,
        peer: &PeerDevice,
        answer: Option<&str>,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        let call = pamp::CallControl {
            action: if answer.is_some() { 1 } else { 3 },
            sdp: answer.unwrap_or_default().to_string(),
            candidates: Vec::new(),
            media_scheme: None,
            chain_counter: None,
            rebase: None,
        };
        let ack = self.send_with_device(peer, 15, &call.encode()?, 0, transport, capability)?;
        self.pending_offers.retain(|k| *k != peer.key());
        self.save()?;
        Ok(ack)
    }

    /// Hangs up every pending offer: for an interface with no call engine.
    pub fn decline_pending_calls(&mut self, transport: &dyn Transport) -> usize {
        let pending = self.pending_offers.clone();
        let mut n = 0;
        for k in pending {
            let Ok(d) = PeerDevice::from_key(&k) else {
                self.pending_offers.retain(|x| *x != k);
                continue;
            };
            let Ok(cap) = self.peer_device_capability(&d) else {
                continue;
            };
            if self.reply_offer(&d, None, transport, &cap).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Sends one call-control item. `action` is 1 answer, 2 ice or 3
    /// hangup; an offer (0) goes to each of the peer's devices through
    /// [`Client::call_offer`], native media scheme. The media stays with
    /// the call engine.
    pub fn send_call(
        &mut self,
        peer: &AccountId,
        action: u64,
        sdp: &str,
        candidates: &[Vec<u8>],
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        if action == 0 {
            let mut first = None;
            for d in self.peer_devices(peer) {
                let cap = self
                    .peer_device_capability(&d)
                    .map(|c| c.to_vec())
                    .unwrap_or_else(|_| capability.to_vec());
                if let Ok((ack, _)) = self.call_offer(&d, sdp, candidates, 0, transport, &cap) {
                    first.get_or_insert(ack);
                }
            }
            return first.ok_or_else(|| Error::NotFound("no device took the offer".into()));
        }
        let call = pamp::CallControl {
            action,
            sdp: sdp.to_string(),
            candidates: candidates.to_vec(),
            media_scheme: None,
            chain_counter: None,
            rebase: None,
        };
        let payload = call.encode()?;
        self.send_content(peer, 15, &payload, transport, capability)
    }

    /// The call-control items in the local store, oldest first.
    pub fn call_signals(&self) -> Vec<pamp::CallControl> {
        self.messages
            .iter()
            .filter(|m| m.content_type == 15)
            .filter_map(|m| pamp::CallControl::decode(&m.payload()).ok())
            .collect()
    }

    /// Writes an envelope file (cddl `envelope-file`).
    pub fn write_envelope_file(path: &Path, file: &pamp::EnvelopeFile) -> Result<()> {
        fs::write(path, file.encode()?)?;
        Ok(())
    }

    /// Reads an envelope file.
    pub fn read_envelope_file(path: &Path) -> Result<pamp::EnvelopeFile> {
        let raw = fs::read(path)?;
        Ok(pamp::EnvelopeFile::decode(&raw)?)
    }

    /// Seals one text message and deposits it at the relay.
    pub fn send_text(
        &mut self,
        peer: &AccountId,
        text: &str,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        self.send_content(peer, 1, text.as_bytes(), transport, capability)
    }

    /// Verifies a signed deposit acknowledgement against the pinned home
    /// key. An empty `sig` passes. The ack returns the time bucket it
    /// signed, so the six-field input is rebuilt exactly, including the
    /// mailbox commitment (relay draft, "deposit").
    fn verify_home_ack(
        &self,
        ack: &DepositAck,
        envelope_body: &[u8],
        mailbox_token: &[u8; 32],
    ) -> Result<()> {
        if ack.sig.is_empty() {
            return Ok(());
        }
        let pinned = self
            .pinned_home_key
            .as_ref()
            .ok_or_else(|| Error::NotFound("no pinned home key".into()))?;
        let pk_bytes = hex_decode(pinned)?;
        let pk = pamp::crypto::RootPublicKey::from_bytes(&pk_bytes)?;
        let mut home_id = [0u8; 32];
        home_id.copy_from_slice(&Sha512::digest(&pk_bytes)[..32]);
        let input = pamp::ack_input(
            &home_id,
            ack.seq,
            envelope_body,
            ack.time_bucket,
            mailbox_token,
        )?;
        if pamp::crypto::root_verify(&pk, &input, &ack.sig).is_ok() {
            Ok(())
        } else {
            Err(Error::Crypto(
                "home key pin break: the acknowledgement does not verify against the pinned home key"
                    .into(),
            ))
        }
    }

    /// Fetches, opens, and acknowledges every message from a peer.
    pub fn receive_from(
        &mut self,
        peer: &AccountId,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<Vec<String>> {
        // Every device session with this account has its own mailbox.
        let mut out = Vec::new();
        for d in self.peer_devices(peer) {
            // A revocation read on the way may end this device's part.
            if self.revoked {
                break;
            }
            if !self.sessions.contains_key(&d.key()) {
                continue;
            }
            out.extend(self.receive_from_device(&d, transport, capability)?);
        }
        // Heads gossiped by this peer are compared with ours.
        self.compare_gossip(transport);
        // History owed to one of this account's devices goes as soon as
        // that device's session has announced its mailbox.
        if self.account_id().ok() == Some(*peer) {
            self.flush_history(transport);
        }
        Ok(out)
    }

    /// This account's intro mailbox tokens, one per home in its record:
    /// first messages by envelope file or BLE arrive under them.
    pub(crate) fn my_intro_tokens(&self) -> Vec<[u8; 32]> {
        self.my_locator_record()
            .map(|r| r.homes.iter().map(|h| h.intro_mailbox_token).collect())
            .unwrap_or_default()
    }

    /// First messages for a bearer with no home (envelope-file and BLE
    /// drafts, "First contact"): one per active device of a contact whose
    /// record and contact code this client holds, under the intro token
    /// of the record's first home. The record is verified as a home
    /// lookup would be, minus the log (no home is involved). Returns the
    /// recipient device and its envelope.
    pub fn first_message_offline(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        text: &str,
    ) -> Result<Vec<(PeerDevice, Envelope)>> {
        record
            .verify_signature(now_secs())
            .map_err(|e| Error::Crypto(format!("the locator record does not verify: {e}")))?;
        if !pamp::check_contact_token(&code.token, &record.account_id, &code.salt) {
            return Err(Error::Crypto(
                "the contact code does not match this account".into(),
            ));
        }
        let devices: Vec<pamp::DeviceEntry> = record
            .roster
            .devices
            .iter()
            .filter(|d| d.status == pamp::identity::device_status::ACTIVE)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for device in devices {
            let pd = PeerDevice::new(record.account_id, device.device_id);
            if self.sessions.contains_key(&pd.key()) {
                continue;
            }
            let content = pamp::Content {
                content_type: 1,
                payload: text.as_bytes().to_vec(),
                ttl_seconds: 0,
                thread_id: 0,
                parent_id: 0,
                parent_author: None,
            };
            let env = self.build_first(record, &device, content, None)?;
            let _ = self.outbox.pop();
            out.push((pd, env));
        }
        self.learn_peer_signers(record)?;
        self.contact_packs.insert(
            hex_encode(&record.account_id),
            (hex_encode(&record.encode()?), hex_encode(&code.to_bytes())),
        );
        self.messages.push(StoredMessage {
            peer: hex_encode(&record.account_id),
            direction: "out".into(),
            content_type: 1,
            payload_hex: hex_encode(text.as_bytes()),
            at: now_secs(),
            parent_id: 0,
            envelope_hash: String::new(),
        });
        self.save()?;
        Ok(out)
    }

    /// Takes one envelope from a bearer with no home, routed by its
    /// mailbox token: one of this account's intro tokens is a first
    /// message, one of the offline tokens of a session belongs to that
    /// session, anything else is not for this device (`Err`). Returns
    /// the sender and, for a text, the text.
    pub(crate) fn take_offline_envelope(
        &mut self,
        envelope: &Envelope,
    ) -> Result<(PeerDevice, Option<String>)> {
        if self.my_intro_tokens().contains(&envelope.mailbox_token) {
            return match self.take_first_message(envelope)? {
                Some(got) => Ok(got),
                None => Err(Error::NotFound(
                    "a first message already taken, or sealed to another device".into(),
                )),
            };
        }
        let mine = self.my_offline_tokens()?;
        let Some((peer, _)) = mine.into_iter().find(|(_, t)| *t == envelope.mailbox_token) else {
            return Err(Error::NotFound(
                "an envelope for a mailbox this device does not hold".into(),
            ));
        };
        let text = self.receive_offline(&peer, envelope)?;
        Ok((peer, text))
    }

    /// The peer's mailbox token for a bearer with no home (relay draft,
    /// "Mailbox token": the same derivation with a home id of 32 zero
    /// bytes), which envelope files, BLE and LoRa address.
    pub(crate) fn peer_offline_token(&self, peer: &PeerDevice) -> Result<[u8; 32]> {
        self.peer_mailbox_token_for(peer, &pamp::relay::ZERO_HOME_ID)
    }

    /// My receiving tokens for a bearer with no home, across sessions
    /// and epochs, each with the session it belongs to.
    pub(crate) fn my_offline_tokens(&self) -> Result<Vec<(PeerDevice, [u8; 32])>> {
        let mut out = Vec::new();
        for key in self.sessions.keys() {
            let peer = PeerDevice::from_key(key)?;
            for token in self.my_mailbox_tokens_for(&peer, &pamp::relay::ZERO_HOME_ID)? {
                out.push((peer.clone(), token));
            }
        }
        Ok(out)
    }

    /// Seals one content item to a peer device for a bearer with no
    /// home: the rekey cadence of `caps` (the bearer's) and the offline
    /// mailbox token. Nothing is queued for a home; the caller owns
    /// delivery.
    pub(crate) fn seal_offline(
        &mut self,
        peer: &PeerDevice,
        content: pamp::Content,
        caps: &pamp::BearerCapabilities,
    ) -> Result<Envelope> {
        let mut envelope = self.seal_content_bearer(peer, content, caps)?;
        let _ = self.outbox.pop();
        envelope.mailbox_token = self.peer_offline_token(peer)?;
        self.save()?;
        Ok(envelope)
    }

    fn receive_from_device(
        &mut self,
        peer: &PeerDevice,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<Vec<String>> {
        self.ensure_home_pin(transport)?;
        let tokens = self.my_mailbox_tokens(peer)?;
        let mut out = Vec::new();
        let mut rotate = false;
        for token in tokens {
            let req = pamp::FetchRequest {
                mailbox_token: token,
                capability: None,
                from_counter: 0,
            };
            let resp = transport.fetch(&req, capability)?;
            for fetched in resp.envelopes {
                // A second home returns the same message again; the
                // replay window catches it, and a corrupt envelope's
                // scope is that envelope alone.
                let content = match self.open_envelope(peer, &fetched.envelope) {
                    Ok(content) => content,
                    Err(e) => {
                        self.log_protocol(format!("dropped an envelope from {}: {e}", peer.key()));
                        transport.ack(&token, capability, fetched.seq)?;
                        self.log_ack(self.pinned_home_id().ok(), &token, fetched.seq);
                        continue;
                    }
                };
                if self
                    .sessions
                    .get(&peer.key())
                    .is_some_and(|s| s.pending_rotation)
                {
                    rotate = true;
                }
                if let Some(text) = self.take_content(peer, content) {
                    out.push(text);
                }
                transport.ack(&token, capability, fetched.seq)?;
                self.log_ack(self.pinned_home_id().ok(), &token, fetched.seq);
            }
        }
        // The second home's mailboxes, when one is configured. The
        // same message may arrive from both homes; the replay window
        // deduplicates.
        if let Some(tb) = self.second_transport() {
            if let Ok(id_b) = self.ensure_second_pin(&tb) {
                if let Ok(tokens_b) = self.my_mailbox_tokens_for(peer, &id_b) {
                    for token in tokens_b {
                        let req_b = pamp::FetchRequest {
                            mailbox_token: token,
                            capability: None,
                            from_counter: 0,
                        };
                        if let Ok(resp_b) =
                            crate::transport::Transport::fetch(&tb, &req_b, capability)
                        {
                            for fetched in resp_b.envelopes {
                                let content = match self.open_envelope(peer, &fetched.envelope) {
                                    Ok(content) => content,
                                    Err(e) => {
                                        self.log_protocol(format!(
                                            "dropped an envelope from {}: {e}",
                                            peer.key()
                                        ));
                                        crate::transport::Transport::ack(
                                            &tb,
                                            &token,
                                            capability,
                                            fetched.seq,
                                        )?;
                                        self.log_ack(Some(id_b), &token, fetched.seq);
                                        continue;
                                    }
                                };
                                if self
                                    .sessions
                                    .get(&peer.key())
                                    .is_some_and(|s| s.pending_rotation)
                                {
                                    rotate = true;
                                }
                                if let Some(text) = self.take_content(peer, content) {
                                    out.push(text);
                                }
                                crate::transport::Transport::ack(
                                    &tb,
                                    &token,
                                    capability,
                                    fetched.seq,
                                )?;
                                self.log_ack(Some(id_b), &token, fetched.seq);
                            }
                        }
                    }
                }
            }
        }
        // A secret owed since first contact goes once the peer's reply
        // has named a capability.
        if self.secret_owed.contains(&peer.key()) {
            if let Ok(cap) = self.peer_device_capability(peer) {
                if self.send_bearer_secret_to(peer, transport, &cap).is_ok() {
                    self.secret_owed.retain(|k| *k != peer.key());
                }
            }
        }
        self.save()?;
        // A completed rekey asks this side to announce a new mailbox
        // epoch (relay draft, "Mailbox token"): a fresh random key, the
        // new mailbox registered before the announcement goes out, and
        // the announcement sent to the peer's current mailbox as
        // content type 20.
        if rotate {
            self.rotate_epoch(peer, transport)?;
        }
        Ok(out)
    }

    /// Handles one opened content item from a peer session: the path
    /// every bearer shares, home or no home. Returns the text to show
    /// when the item is a text message. Acknowledging is the caller's:
    /// a home acks by sequence, and the offline bearers acknowledge in
    /// their own way, or not at all.
    fn take_content(&mut self, peer: &PeerDevice, content: pamp::Content) -> Option<String> {
        if content.content_type == 20 {
            // A mailbox epoch announcement (relay draft, "The first
            // message and the reply path"). Store the peer's new epoch;
            // it is not a message.
            if let Ok(ann) = pamp::EpochAnnouncement::decode(&content.payload) {
                self.apply_peer_announcement(peer, &ann);
            }
            return None;
        }
        if content.content_type == 17 {
            if let Some(h) = gossip_head(&content.payload) {
                self.gossip_in.push((peer.account, h));
            }
        }
        if matches!(content.content_type, 23 | 24) {
            self.take_device_control(peer, content.content_type, &content.payload);
            return None;
        }
        if content.content_type == 22 {
            self.take_transcript(peer, &content);
            return None;
        }
        if content.content_type == 25 {
            self.take_bearer_secret(peer, &content.payload);
            return None;
        }
        if content.content_type == 19 {
            self.take_abuse_report(peer, &content.payload);
        }
        self.messages.push(StoredMessage {
            peer: hex_encode(&peer.account),
            direction: "in".into(),
            content_type: content.content_type,
            payload_hex: hex_encode(&content.payload),
            at: now_secs(),
            parent_id: content.parent_id,
            envelope_hash: self.last_opened.take().unwrap_or_default(),
        });
        if content.content_type == 1 {
            return String::from_utf8(content.payload.clone()).ok();
        }
        None
    }

    /// Stores a contact's BLE secret, arrived as content type 25 (BLE
    /// draft, "Discovery"): the secret is what lets this device
    /// recognise the contact's rotating advertisement hints.
    fn take_bearer_secret(&mut self, from: &PeerDevice, payload: &[u8]) {
        let secret: Option<[u8; 32]> = (|| {
            let v = pamp::cbor::decode(payload).ok()?;
            let mut r = pamp::cbor::MapReader::new(&v, "bearer-secret").ok()?;
            let secret = r.fixed::<32>(1).ok()?;
            r.finish().ok()?;
            Some(secret)
        })();
        match secret {
            Some(secret) => {
                self.peer_ble_secrets
                    .insert(hex_encode(&from.account), hex_encode(&secret));
                let _ = self.save();
            }
            None => self.log_protocol(format!(
                "dropped a malformed bearer secret from {}",
                from.key()
            )),
        }
    }

    /// Opens and handles one envelope that arrived over a bearer with
    /// no home (envelope file, BLE, LoRa), addressed by the mailbox
    /// token of the relay draft's zero-home derivation. Nothing is
    /// acknowledged here: those bearers acknowledge in their own way,
    /// or not at all.
    pub(crate) fn receive_offline(
        &mut self,
        peer: &PeerDevice,
        envelope: &Envelope,
    ) -> Result<Option<String>> {
        let content = self.open_envelope(peer, envelope)?;
        Ok(self.take_content(peer, content))
    }

    /// Announces my next mailbox epoch for the session with `peer`.
    fn rotate_epoch(&mut self, peer: &PeerDevice, transport: &dyn Transport) -> Result<()> {
        let me = self.identity.account_bytes()?;
        let (epoch, key, pending) = {
            let session = self
                .sessions
                .get_mut(&peer.key())
                .ok_or_else(|| Error::NotFound("no session".into()))?;
            session.pending_rotation = false;
            session.my_epoch += 1;
            let mut key = [0u8; 32];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut key);
            session.my_mailbox_key = Some(hex_encode(&key));
            (session.my_epoch, key, session.peer_deposit_cap.clone())
        };
        self.save()?;
        let token = self
            .my_mailbox_tokens(peer)?
            .first()
            .copied()
            .ok_or_else(|| Error::NotFound("no mailbox token".into()))?;
        let dev = self.device_capability()?;
        transport.capability_issue(&token, 2, 0, &capability_hash(&dev), &dev)?;
        let pairs = self.issue_home_caps(peer, transport)?;
        let announcement = pamp::EpochAnnouncement {
            epoch,
            mailbox_key: key,
            homes: pairs,
        };
        // The announcement deposits to the peer's current mailbox. If
        // the peer has issued no capability yet, the rotation waits
        // for the next receive.
        if let Some(cap_hex) = pending {
            let cap: [u8; 32] = hex_decode(&cap_hex)?
                .try_into()
                .map_err(|_| Error::Crypto("capability size".into()))?;
            self.send_with_device(peer, 20, &announcement.encode()?, 0, transport, &cap)?;
            let _ = me;
        } else {
            if let Some(session) = self.sessions.get_mut(&peer.key()) {
                session.pending_rotation = true;
            }
        }
        Ok(())
    }

    /// Case-insensitive search over stored text messages.
    pub fn search(&self, query: &str) -> Vec<&StoredMessage> {
        let q = query.to_lowercase();
        self.messages
            .iter()
            .filter(|m| {
                m.text()
                    .map(|t| t.to_lowercase().contains(&q))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// Builds this device's roster entry, signed by the root key.
    pub fn roster(&self, authority: &RootAuthority, version: u64) -> Result<pamp::Roster> {
        let mut roster = self.roster_unsigned(version)?;
        roster.root_sig = authority.sign(&roster.signing_input()?);
        Ok(roster)
    }

    /// The roster this device would sign: itself and every other device
    /// of the account it knows, unsigned (field 4 empty, signer root).
    fn roster_unsigned(&self, version: u64) -> Result<pamp::Roster> {
        let now = now_secs();
        let sig_pk = self.identity.device_sig_public()?;
        let kem_pk = self.identity.device_kem_public()?;
        let entry = pamp::DeviceEntry {
            device_id: self.identity.device_bytes()?,
            sig_pk: sig_pk.to_bytes(),
            kem_pk: pamp::HybridKemPk {
                pk_x: kem_pk.x,
                pk_ml: kem_pk.ml.clone(),
            },
            lease_start: now,
            lease_end: now + 30 * 86_400,
            role: 1,
            status: 1,
        };
        let mut devices = vec![entry];
        for hex in &self.own_devices {
            let d = pamp::DeviceEntry::from_value(&pamp::cbor::decode(&hex_decode(hex)?)?)?;
            if d.device_id != devices[0].device_id {
                devices.push(d);
            }
        }
        let roster = pamp::Roster {
            account_id: self.identity.account_bytes()?,
            version,
            devices,
            root_sig: Vec::new(),
            signer: 0,
            signer_device: None,
            custody: None,
        };
        Ok(roster)
    }

    /// Publishes this account's locator record (built by
    /// [`Self::locator`] or [`Self::locator2`]) to the log behind each
    /// home (relay draft, "locator-publish"). The answer names the tree
    /// size the record will appear at and when its merge delay ends;
    /// the record is not published until a later [`Self::lookup`] sees
    /// it in a head this client trusts.
    pub fn publish_locator(
        &mut self,
        transport: &dyn Transport,
    ) -> Result<Vec<pamp::LocatorPublishResponse>> {
        let hex = self
            .my_locator
            .clone()
            .ok_or_else(|| Error::NotFound("no locator record to publish".into()))?;
        let record = pamp::LocatorRecord::decode(&hex_decode(&hex)?)?;
        self.ensure_home_pin(transport)?;
        let mut out = vec![transport.locator_publish(&record)?];
        if let Some(t_b) = self.second_transport() {
            self.ensure_second_pin(&t_b)?;
            out.push(t_b.locator_publish(&record)?);
        }
        Ok(out)
    }

    /// Finds the account behind a contact code through the transparency
    /// log of the pinned home (relay draft, "locator-resolve" and
    /// "locator-get"; locator draft, "Key transparency proof"). Every
    /// check runs before any field is used:
    ///
    /// 1. both heads carry the home's signature, under the pinned key
    ///    (the home is the log operator and its own single witness in
    ///    this reference);
    /// 2. the head extends the newest head this client saw at the home,
    ///    by a consistency proof, and is then remembered;
    /// 3. the record is in the log: its rebuilt leaf has a valid
    ///    inclusion proof under the head, at the account's label;
    /// 4. the record verifies under the signer rules;
    /// 5. the label is the one the token resolved to, and the contact
    ///    code's token and salt bind to the account.
    ///
    /// A staged update, when the log holds one, passes the same checks
    /// and comes back for the caller to show as "locator change
    /// pending" (locator draft, "Staged updates and the veto window").
    pub fn lookup(
        &mut self,
        code: &pamp::ContactCode,
        transport: &dyn Transport,
    ) -> Result<Lookup> {
        self.ensure_home_pin(transport)?;
        let log_key = pamp::crypto::RootPublicKey::from_bytes(&hex_decode(
            self.pinned_home_key
                .as_ref()
                .ok_or_else(|| Error::NotFound("no pinned home key".into()))?,
        )?)?;
        let home = hex_encode(&self.pinned_home_id()?);
        if self.refused_logs.contains(&home) {
            return Err(Error::Crypto(
                "this home's transparency log equivocated (two heads disagree): refused".into(),
            ));
        }
        let remembered = match self.kt_heads.get(&home) {
            Some((size, root)) => {
                let root: [u8; 32] = hex_decode(root)?
                    .try_into()
                    .map_err(|_| Error::Crypto("a remembered log root is malformed".into()))?;
                Some((*size, root))
            }
            None => None,
        };

        let resolved = transport.locator_resolve(&code.token)?;
        resolved.head.verify(&log_key)?;
        let resp = transport.locator_get(&pamp::LocatorGetRequest {
            label: resolved.label,
            include_proof: true,
            known_size: remembered.map(|(size, _)| size),
        })?;
        resp.head.verify(&log_key)?;
        if resp.head.head.size < resolved.head.head.size {
            return Err(Error::Crypto(
                "the log moved backwards between calls".into(),
            ));
        }
        let check = |record: &pamp::LocatorRecord| -> Result<()> {
            pamp::verify_locator_proof(record, &resp.head.head, remembered)?;
            record
                .verify_signature(now_secs())
                .map_err(|e| Error::Crypto(format!("the locator record does not verify: {e}")))?;
            if pamp::kt_label(&record.account_id) != resolved.label {
                return Err(Error::Crypto("the record belongs to another label".into()));
            }
            Ok(())
        };
        check(&resp.record)?;
        if let Some(staged) = &resp.staged {
            // Staged means not appended yet, so it has no inclusion
            // proof against the head; its own signature is what counts.
            staged.verify_signature(now_secs()).map_err(|e| {
                Error::Crypto(format!("the staged locator record does not verify: {e}"))
            })?;
        }
        if !pamp::check_contact_token(&code.token, &resp.record.account_id, &code.salt) {
            return Err(Error::Crypto(
                "the contact code does not match this account".into(),
            ));
        }
        self.kt_heads.insert(
            home,
            (resp.head.head.size, hex_encode(&resp.head.head.root)),
        );
        self.save()?;
        Ok(Lookup {
            record: resp.record,
            staged: resp.staged,
        })
    }

    /// This account's record as the first home's log holds it, found by
    /// the account's label rather than a contact code (a recovered device
    /// has no contact code). `None` when the log has no record for it.
    /// Verified as [`Self::lookup`] verifies: head signature, proof
    /// against the remembered head, record signature, label.
    pub fn lookup_own(&mut self, transport: &dyn Transport) -> Result<Option<pamp::LocatorRecord>> {
        let account = self.identity.account_bytes()?;
        self.lookup_account(&account, transport)
    }

    /// Any account's record as the first home's log holds it, by the
    /// account's public label (locator draft, "VRF labels"), verified as
    /// [`Self::lookup_own`] verifies. `None` when the log has none.
    pub fn lookup_account(
        &mut self,
        account: &AccountId,
        transport: &dyn Transport,
    ) -> Result<Option<pamp::LocatorRecord>> {
        let account = *account;
        self.ensure_home_pin(transport)?;
        let log_key = pamp::crypto::RootPublicKey::from_bytes(&hex_decode(
            self.pinned_home_key
                .as_ref()
                .ok_or_else(|| Error::NotFound("no pinned home key".into()))?,
        )?)?;
        let home = hex_encode(&self.pinned_home_id()?);
        let remembered = match self.kt_heads.get(&home) {
            Some((size, root)) => Some((
                *size,
                hex_decode(root)?
                    .try_into()
                    .map_err(|_| Error::Crypto("a remembered log root is malformed".into()))?,
            )),
            None => None,
        };
        let label = pamp::kt_label(&account);
        let resp = match transport.locator_get(&pamp::LocatorGetRequest {
            label,
            include_proof: true,
            known_size: remembered.map(|(size, _)| size),
        }) {
            Ok(r) => r,
            Err(Error::Transport(e))
                if e.contains("404") || e.to_lowercase().contains("not found") =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        resp.head.verify(&log_key)?;
        pamp::verify_locator_proof(&resp.record, &resp.head.head, remembered)?;
        resp.record
            .verify_signature(now_secs())
            .map_err(|e| Error::Crypto(format!("the locator record does not verify: {e}")))?;
        if resp.record.account_id != account {
            return Err(Error::Crypto(
                "the log returned another account's record".into(),
            ));
        }
        // A staged record is verified too (it may become current), and
        // its version counts for the next publish: the home refuses
        // anything not above both.
        let mut latest = resp.record.version;
        if let Some(staged) = &resp.staged {
            // Not in the tree yet: no inclusion proof, signature only.
            staged.verify_signature(now_secs()).map_err(|e| {
                Error::Crypto(format!("the staged locator record does not verify: {e}"))
            })?;
            latest = latest.max(staged.version);
        }
        self.kt_heads.insert(
            home,
            (resp.head.head.size, hex_encode(&resp.head.head.root)),
        );
        self.latest_own = Some(latest);
        self.save()?;
        Ok(Some(resp.record))
    }

    /// The highest locator version this home has seen for this account,
    /// from the last [`Self::lookup_account`] (the current record or a
    /// staged one).
    pub fn latest_own_version(&self) -> Option<u64> {
        self.latest_own
    }

    /// First contact through the log: [`Self::lookup`], then
    /// [`Self::send_first_message`] to the verified record. This is the
    /// compliant path; handing `send_first_message` a record received
    /// out of band skips the transparency checks.
    pub fn first_contact(
        &mut self,
        code: &pamp::ContactCode,
        text: &str,
        transport: &dyn Transport,
    ) -> Result<(Lookup, Option<DepositAck>)> {
        let found = self.lookup(code, transport)?;
        if found.staged.is_some() {
            // Locator draft: "clients that observe a staged record MUST
            // surface a 'locator change pending' notice".
            self.notices.push(format!(
                "locator change pending for {}",
                hex_encode(&found.record.account_id[..8])
            ));
        }
        // No device to introduce myself to (every active one already has
        // a session) is not a failure: the contact is reachable, and
        // nothing is deposited.
        let ack = match self.send_first_message(&found.record, code, text, transport) {
            Ok(ack) => Some(ack),
            Err(Error::NotFound(e)) if e.contains("no active device") => None,
            Err(e) => return Err(e),
        };
        self.learn_peer_signers(&found.record)?;
        // The BLE secret goes to each contact when the contact is added
        // (BLE draft, "Discovery"), sealed over the new session as
        // content type 25 (pinned for -01). The reply names the deposit
        // capability, so it is owed until then.
        for d in self.peer_devices(&found.record.account_id) {
            if !self.secret_owed.contains(&d.key()) {
                self.secret_owed.push(d.key());
            }
        }
        self.save()?;
        Ok((found, ack))
    }

    /// Records the active devices' signature keys from a peer's verified
    /// locator record (its roster is signed by the peer's root), for the
    /// signed room profile.
    pub fn learn_peer_signers(&mut self, record: &pamp::LocatorRecord) -> Result<()> {
        let signers: Vec<String> = record
            .roster
            .devices
            .iter()
            .filter(|d| d.status == pamp::identity::device_status::ACTIVE)
            .map(|d| hex_encode(&d.sig_pk))
            .collect();
        self.peer_signers
            .insert(hex_encode(&record.account_id), signers);
        self.save()?;
        Ok(())
    }

    /// Signs a device revocation. `flavour` is 1 (retired) or 2
    /// (compromised).
    pub fn revoke(
        &self,
        authority: &RootAuthority,
        device_id: [u8; 16],
        flavour: u64,
        roster_version: u64,
    ) -> Result<pamp::Revocation> {
        let mut rev = pamp::Revocation {
            account_id: self.identity.account_bytes()?,
            device_id,
            flavour,
            roster_version,
            sig: Vec::new(),
            remote_wipe: flavour == 2,
        };
        rev.sig = authority.sign(&rev.encode()?);
        Ok(rev)
    }

    /// Verifies a revocation against an account root public key.
    pub fn verify_revocation(rev: &pamp::Revocation, root: &RootPublicKey) -> Result<()> {
        let mut unsigned = rev.clone();
        unsigned.sig.clear();
        pamp::crypto::root_verify(root, &unsigned.encode()?, &rev.sig)
            .map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Signs a succession statement to a new account.
    pub fn succession(
        &self,
        authority: &RootAuthority,
        new_account: &AccountId,
    ) -> Result<pamp::SuccessionStatement> {
        let mut st = pamp::SuccessionStatement {
            old_account: self.identity.account_bytes()?,
            new_account: *new_account,
            sig: Vec::new(),
            issued_at: now_secs(),
        };
        st.sig = authority.sign(&st.encode()?);
        Ok(st)
    }

    /// Verifies a succession statement against the old account root key.
    pub fn verify_succession(
        st: &pamp::SuccessionStatement,
        old_root: &RootPublicKey,
    ) -> Result<()> {
        let mut unsigned = st.clone();
        unsigned.sig.clear();
        pamp::crypto::root_verify(old_root, &unsigned.encode()?, &st.sig)
            .map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Verifies a roster against an account root public key.
    pub fn verify_roster(roster: &pamp::Roster, root: &RootPublicKey) -> Result<()> {
        let mut unsigned = roster.clone();
        unsigned.root_sig.clear();
        pamp::crypto::root_verify(root, &unsigned.encode()?, &roster.root_sig)?;
        Ok(())
    }

    /// Builds this device's locator record, signed by the root key, and
    /// generates the contact code that goes with it: the record's
    /// token, its 16-byte salt (field 14) and a never-published intro
    /// secret (locator draft, "Contact token"). The record is kept in
    /// the store so the intro mailbox token can be read back; the
    /// contact code is served by [`Self::contact_code`].
    pub fn locator(
        &mut self,
        authority: &RootAuthority,
        version: u64,
        home: pamp::HomeEntry,
    ) -> Result<pamp::LocatorRecord> {
        self.locator_homes(authority, version, vec![home], None)
    }

    /// Builds a staged locator update: field 12 set to `effective_at`.
    /// Homes keep serving the current record until that time, and the
    /// account's devices see the change as pending and may veto it with
    /// a higher version effective no later (locator draft, "Staged
    /// updates and the veto window").
    pub fn locator_staged(
        &mut self,
        authority: &RootAuthority,
        version: u64,
        home: pamp::HomeEntry,
        effective_at: u64,
    ) -> Result<pamp::LocatorRecord> {
        self.locator_homes(authority, version, vec![home], Some(effective_at))
    }

    /// Builds the locator record with TWO homes, as the relay draft
    /// requires ("Homes, two of them"): a sender deposits to both and
    /// a recipient pulls from both.
    pub fn locator2(
        &mut self,
        authority: &RootAuthority,
        version: u64,
        home_a: pamp::HomeEntry,
        home_b: pamp::HomeEntry,
    ) -> Result<pamp::LocatorRecord> {
        self.locator_homes(authority, version, vec![home_a, home_b], None)
    }

    /// Builds and stores this account's locator record naming every home
    /// in `homes`, in order (locator draft: a record lists the account's
    /// homes; the relay draft's two-home fan-out uses the first two).
    pub fn locator_with_homes(
        &mut self,
        authority: &RootAuthority,
        version: u64,
        homes: Vec<pamp::HomeEntry>,
    ) -> Result<pamp::LocatorRecord> {
        if homes.is_empty() {
            return Err(Error::NotFound(
                "a locator record names at least one home".into(),
            ));
        }
        self.locator_homes(authority, version, homes, None)
    }

    /// Builds and stores this account's record signed by this device
    /// instead of the root (devices draft, "Renewal": a current device
    /// signs a roster update; the root key is not needed). The roster is
    /// device-signed and the record carries the chain back to the last
    /// root-signed roster (locator field 15, pinned for -01).
    pub fn locator_by_device(
        &mut self,
        version: u64,
        homes: Vec<pamp::HomeEntry>,
    ) -> Result<pamp::LocatorRecord> {
        if homes.is_empty() {
            return Err(Error::NotFound(
                "a locator record names at least one home".into(),
            ));
        }
        self.locator_signed(None, version, homes, None)
    }

    fn locator_homes(
        &mut self,
        authority: &RootAuthority,
        version: u64,
        homes: Vec<pamp::HomeEntry>,
        effective_time: Option<u64>,
    ) -> Result<pamp::LocatorRecord> {
        self.locator_signed(Some(authority), version, homes, effective_time)
    }

    fn locator_signed(
        &mut self,
        authority: Option<&RootAuthority>,
        version: u64,
        homes: Vec<pamp::HomeEntry>,
        effective_time: Option<u64>,
    ) -> Result<pamp::LocatorRecord> {
        use rand::RngCore;
        let current = self.my_locator_record().ok();
        // A republish keeps the contact token, its salt, the intro
        // secret and the intro key: rotating them is a separate act
        // (locator draft, "Rotation and blocking"), and changing the
        // intro key would make a device-signed record staged.
        let kem_pk = self.identity.device_kem_public()?;
        let mut token_salt = [0u8; 16];
        let mut intro_secret = [0u8; 16];
        // The salt is the record's, else the one this store kept, else
        // fresh: so the contact code stays the same across restarts and
        // republishes (rotating it is a separate, deliberate act).
        let kept = current.as_ref().map(|c| c.token_salt).or_else(|| {
            self.token_salt
                .as_deref()
                .and_then(|h| hex_decode(h).ok())
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
        });
        match (&current, self.intro_secret.as_deref()) {
            (Some(c), Some(sec)) if hex_decode(sec)?.len() == 16 => {
                token_salt = c.token_salt;
                intro_secret.copy_from_slice(&hex_decode(sec)?);
            }
            _ => {
                match kept {
                    Some(salt) => token_salt = salt,
                    None => rand::rngs::OsRng.fill_bytes(&mut token_salt),
                }
                rand::rngs::OsRng.fill_bytes(&mut intro_secret);
            }
        }
        self.token_salt = Some(hex_encode(&token_salt));
        let my_intro = pamp::HybridKemPk {
            pk_x: kem_pk.x,
            pk_ml: kem_pk.ml.clone(),
        };
        let intro_kem_pk = current
            .as_ref()
            .map(|c| c.intro_key.intro_kem_pk.clone())
            .unwrap_or(my_intro.clone());
        let one_time = if intro_kem_pk == my_intro {
            self.refresh_spool()?
        } else {
            current
                .as_ref()
                .map(|c| c.intro_key.one_time.clone())
                .unwrap_or_default()
        };
        let account_id = self.identity.account_bytes()?;
        let contact_token = pamp::contact_token(&account_id, &token_salt);
        let me = self.identity.device_bytes()?;
        let (roster, roster_chain) = match authority {
            Some(a) => (self.roster(a, version)?, Vec::new()),
            None => {
                // The chain: the current record's chain and roster, back
                // to the last root-signed one.
                let current = self.my_locator_record()?;
                let mut chain = if current.roster.signer == pamp::identity::roster_signer::ROOT {
                    Vec::new()
                } else {
                    current.roster_chain.clone()
                };
                chain.push(current.roster.clone());
                if chain.len() > pamp::locator::MAX_ROSTER_CHAIN {
                    return Err(Error::Crypto(
                        "the roster chain is full: sign the next roster with the root (--recover)"
                            .into(),
                    ));
                }
                let unsigned = self.roster_unsigned(current.roster.version + 1)?;
                // The same devices: the roster in force stays, and the
                // chain does not grow.
                let same = {
                    let ids = |r: &pamp::Roster| {
                        let mut v: Vec<([u8; 16], u64)> =
                            r.devices.iter().map(|d| (d.device_id, d.status)).collect();
                        v.sort();
                        v
                    };
                    ids(&unsigned) == ids(&current.roster)
                };
                if same {
                    (current.roster.clone(), current.roster_chain.clone())
                } else {
                    let mut roster = unsigned;
                    roster.sign_by_device(me, &self.identity.device_sig_secret()?)?;
                    (roster, chain)
                }
            }
        };
        let devices: Vec<[u8; 16]> = roster
            .devices
            .iter()
            .filter(|d| d.status == pamp::identity::device_status::ACTIVE)
            .map(|d| d.device_id)
            .collect();
        let mut record = pamp::LocatorRecord {
            effective_time,
            account_id: self.identity.account_bytes()?,
            version,
            devices,
            homes,
            intro_key: pamp::IntroKey {
                intro_kem_pk,
                one_time,
            },
            contact_token,
            issued_at: now_secs(),
            root_sig: Vec::new(),
            // The record is not yet in the log: it carries the
            // placeholder proof (relay draft, "locator-publish"; the
            // form is pinned in pamp::KtProof::placeholder).
            kt_proof: pamp::KtProof::placeholder(),
            roster,
            signer: 0,
            signer_device: None,
            // 13: the root public key, so a first-contact sender can
            // verify the record; 14: the contact token's salt (locator
            // draft, "Schema" fields 13 and 14).
            root_pk: self.identity.root_public()?.to_bytes(),
            token_salt,
            roster_chain,
        };
        // Field 8 signs fields 1-7, 10, 11, 13, 14, 15 (and 12 when set),
        // never field 9: the log fills the proof in later (locator
        // draft, "Signing").
        // A device-signed record that changes the homes or the intro key
        // is staged: it takes effect after the 24-hour veto window
        // (locator draft, "Staged updates and the veto window"). A
        // root-signed one takes effect at once.
        if authority.is_none() {
            if let Some(c) = &current {
                let ids = |hs: &[pamp::HomeEntry]| {
                    let mut v: Vec<[u8; 32]> = hs.iter().map(|h| h.home_id).collect();
                    v.sort();
                    v
                };
                if ids(&c.homes) != ids(&record.homes)
                    || c.intro_key.intro_kem_pk != record.intro_key.intro_kem_pk
                {
                    record.effective_time = Some(now_secs() + VETO_WINDOW_SECS);
                }
            }
        }
        match authority {
            Some(a) => record.root_sig = a.sign(&record.signed_bytes()?),
            None => {
                record.signer = 1;
                record.signer_device = Some(me);
                record.root_sig = pamp::crypto::device_sign(
                    &self.identity.device_sig_secret()?,
                    &record.signed_bytes()?,
                );
            }
        }
        record
            .verify_signature(now_secs())
            .map_err(|e| Error::Crypto(format!("the new record does not verify: {e}")))?;
        self.intro_secret = Some(hex_encode(&intro_secret));
        self.my_locator = Some(hex_encode(&record.encode()?));
        self.save()?;
        Ok(record)
    }

    /// Encrypts the local store into a password-protected backup.
    pub fn backup(&self, password: &str) -> Result<pamp::BackupContainer> {
        let raw = serde_json::to_vec(&self.state())?;
        Ok(pamp::crypto::backup_seal(&raw, password)?)
    }

    /// Restores the local store from a backup.
    pub fn restore(&mut self, container: &pamp::BackupContainer, password: &str) -> Result<()> {
        let raw = pamp::crypto::backup_open(container, password)?;
        let state: State = serde_json::from_slice(&raw)?;
        self.identity = state.identity;
        self.sessions = state.sessions;
        self.outbox = state.outbox;
        self.contacts = state.contacts;
        self.rooms = state.rooms;
        self.channel_posts = state.channel_posts;
        self.messages = state.messages;
        self.save()
    }

    /// Encrypts the sync payload and signs it with this device's key, the
    /// crate's own sealing (devices draft, "Rollback detection"): the
    /// signature covers the version and the ciphertext, so a stale blob
    /// is refused.
    pub fn sync_blob(&self, key: &[u8; 32]) -> Result<pamp::SyncBlob> {
        let signer = self.identity.device_sig_secret()?;
        pamp::SyncBlob::seal(&self.sync_payload(), 1, key, &signer)
            .map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Decrypts a sync blob.
    pub fn apply_sync(
        &self,
        blob: &pamp::SyncBlob,
        key: &[u8; 32],
        last_seen_version: Option<u64>,
    ) -> Result<pamp::SyncPayload> {
        let signer = self.identity.device_sig_public()?;
        blob.open(key, &signer, last_seen_version)
            .map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Bearer capabilities for this client. Push is enabled.
    pub fn bearer_capabilities(&self) -> pamp::BearerCapabilities {
        pamp::BearerCapabilities {
            max_frame: 1 << 20,
            resume: true,
            push: true,
            rekey_messages: 32,
            shaping_level: pamp::relay::shaping_level::FULL,
            rekey_days: Some(7),
        }
    }

    /// Stores a room the client created or joined.
    pub fn create_room(&mut self, room: &pamp::RoomCreate) -> Result<()> {
        self.rooms
            .insert(hex_encode(&room.room_id), hex_encode(&room.encode()?));
        self.save()
    }

    /// Loads a stored room.
    pub fn room(&self, room_id: &[u8; 32]) -> Result<pamp::RoomCreate> {
        let raw = self
            .rooms
            .get(&hex_encode(room_id))
            .ok_or_else(|| Error::NotFound("room".into()))?;
        Ok(pamp::RoomCreate::decode(&hex_decode(raw)?)?)
    }

    /// Stores a channel post.
    pub fn post_channel(&mut self, post: &pamp::ChannelPost) -> Result<()> {
        self.channel_posts.push(hex_encode(&post.encode()?));
        self.save()
    }

    /// The local sync payload, derived from the address book.
    pub fn sync_payload(&self) -> pamp::SyncPayload {
        // Every account this client talks to: named contacts and every
        // peer with a session (this account's own devices excluded).
        let me = self.account_id().ok();
        let mut accounts: Vec<String> = self
            .contacts
            .values()
            .map(|c| c.account_id.clone())
            .collect();
        for a in self.peer_accounts() {
            if Some(a) != me {
                accounts.push(hex_encode(&a));
            }
        }
        accounts.sort();
        accounts.dedup();
        let conversations: Vec<pamp::ConversationEntry> = accounts
            .iter()
            .filter_map(|c| {
                let account = hex_decode(c).ok()?;
                let mut h = Sha256::new();
                h.update(b"pamp/conversation/1");
                h.update(&account);
                let mut conversation_id = [0u8; 32];
                conversation_id.copy_from_slice(&h.finalize());
                Some(pamp::ConversationEntry {
                    conversation_id,
                    archived: false,
                    pinned: false,
                    last_read: 0,
                })
            })
            .collect();
        // Each conversation carries a read watermark, 0 when nothing is
        // read (sync.cddl's `[1* read-watermark]`; an account with no
        // conversations cannot sync — a -01 defect, recorded in the
        // pamp sync module's docs).
        let watermarks = conversations
            .iter()
            .map(|c| pamp::ReadWatermark {
                conversation_id: c.conversation_id,
                counter: c.last_read,
                at: now_secs(),
            })
            .collect();
        // Field 3 carries this account's BLE secret (BLE draft,
        // "Discovery": the secret is kept in the sync blob), as a CBOR
        // map `{1: secret}`; pinned for -01.
        let settings = match &self.ble_secret {
            Some(hex) => hex_decode(hex)
                .ok()
                .and_then(|b| {
                    pamp::cbor::encode(&pamp::cbor::Value::Map(vec![(
                        pamp::cbor::Value::Uint(1),
                        pamp::cbor::Value::Bytes(b),
                    )]))
                    .ok()
                })
                .unwrap_or_default(),
            None => Vec::new(),
        };
        pamp::SyncPayload {
            conversations,
            watermarks,
            settings,
            contact_token_salts: Vec::new(),
            ack_log: self.ack_log.clone(),
        }
    }
}

/// The signed deposit acknowledgement input, per the relay draft's
/// "deposit" section: the six-field map including the mailbox
/// commitment, deterministically encoded. The relay computes the same
/// bytes; the test suites cross-check the implementations byte for
/// byte.
pub fn ack_input(
    home_id: &[u8; 32],
    seq: u64,
    envelope: &[u8],
    bucket: u64,
    mailbox_token: &[u8; 32],
) -> Vec<u8> {
    pamp::ack_input(home_id, seq, envelope, bucket, mailbox_token).expect("ack input encodes")
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("client.json")
}

/// A provisional mailbox token used when an envelope is sealed offline.
/// The deposit request replaces it with the draft-00 session token once
/// the home is pinned, so nothing is ever deposited under it.
fn provisional_mailbox_token(peer: &AccountId) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(b"pamp/mailbox/provisional/1");
    h.update(peer);
    let out = h.finalize();
    let mut token = [0u8; 32];
    token.copy_from_slice(&out[..32]);
    token
}

/// The stored form of a capability on the home: SHA-512 cut to 32 (relay
/// draft, "capability-issue"). The home never holds the capability
/// itself, only this hash.
/// Verifies a receipt against an already-pinned home key, with no
/// transport in scope: rebuild the six-field ack input and check the
/// composite signature (relay draft, "deposit").
fn verify_offline(
    pk_bytes: &[u8],
    ack: &DepositAck,
    envelope_body: &[u8],
    mailbox_token: &[u8; 32],
) -> bool {
    let Ok(pk) = pamp::crypto::RootPublicKey::from_bytes(pk_bytes) else {
        return false;
    };
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(pk_bytes)[..32]);
    let Ok(input) = pamp::ack_input(
        &home_id,
        ack.seq,
        envelope_body,
        ack.time_bucket,
        mailbox_token,
    ) else {
        return false;
    };
    pamp::crypto::root_verify(&pk, &input, &ack.sig).is_ok()
}

fn capability_hash(cap: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(cap);
    let out = h.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&out[..32]);
    hash
}

/// Replaces a session's sending chain key, zeroing the one it held.
fn set_chain(session: &mut Session, next: &[u8; 64]) {
    let mut old = std::mem::replace(&mut session.k_chain, hex_encode(next));
    old.zeroize();
}

/// Replaces a session's receiving chain key, zeroing the one it held.
fn set_recv_chain(session: &mut Session, next: &[u8; 64]) {
    let mut old = std::mem::replace(&mut session.k_recv, hex_encode(next));
    old.zeroize();
}

/// One direction of a session's chain (pinned for -01). -00 has a single
/// `K_ck` per session, which only works while messages strictly
/// alternate: two messages in flight in opposite directions derive from
/// the same chain position and the session desynchronises for good. The
/// direction sent by device `X` starts at `HKDF-Expand(K_ck, "pamp/chain/dir/1"
/// || account_X || device_X, 64)`, where `K_ck` is the core draft's.
/// A rekey heals the chain it travels on; each side rekeys its own
/// sending direction on its own cadence, so both directions heal.
pub fn direction_chain(k_ck: &[u8; 64], sender: &PeerDevice) -> [u8; 64] {
    let mut info = b"pamp/chain/dir/1".to_vec();
    info.extend_from_slice(&sender.account);
    info.extend_from_slice(&sender.device);
    let mut out = [0u8; 64];
    pamp::hkdf_expand(k_ck, &info, &mut out);
    out
}

/// Franking tags kept for envelopes sent, and envelopes kept for
/// reporting (oldest dropped first).
const FRANK_SENT_KEPT: usize = 4096;
const FRANK_RECV_KEPT: usize = 512;

/// The key under which an envelope's franking tag is kept: SHA-512 of
/// the sealed body, cut to 32 bytes, hex.
fn envelope_hash(body: &[u8]) -> String {
    hex_encode(&Sha512::digest(body)[..32])
}

/// A kt-head item (content type 17): `{1: tree size, 2: root hash}`.
fn gossip_head(payload: &[u8]) -> Option<pamp::KtHead> {
    let v = pamp::cbor::decode(payload).ok()?;
    let mut r = pamp::cbor::MapReader::new(&v, "kt-head").ok()?;
    let size = r.uint(1).ok()?;
    let root: [u8; 32] = r.fixed(2).ok()?;
    r.finish().ok()?;
    Some(pamp::KtHead { size, root })
}

/// The size-class buckets of the default shaping profile, in bytes.
pub(crate) const BUCKETS: [usize; 7] = [256, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576];

/// Builds bytes whose length grows with a fill length `n`, and finds the
/// `n` that makes `overhead` plus that length exactly a bucket (shaping
/// draft: pad to the smallest bucket that fits). Where a CBOR length
/// header boundary makes exact impossible, the result is at most two
/// bytes short of the bucket; it never exceeds it.
pub(crate) fn pad_to_bucket(
    overhead: usize,
    build: impl Fn(usize) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let base = build(0)?;
    let target = BUCKETS
        .iter()
        .copied()
        .find(|b| *b >= base.len() + overhead)
        .ok_or_else(|| Error::Pamp("a message does not fit size class 6".into()))?;
    let mut n = target - overhead - base.len();
    let mut best = base;
    for _ in 0..6 {
        let out = build(n)?;
        let total = out.len() + overhead;
        if total == target {
            return Ok(out);
        }
        if total < target {
            best = out;
            n += target - total;
        } else {
            n = n.saturating_sub(total - target);
        }
    }
    // A header boundary: the longest fill that stays inside the bucket.
    while n > 0 {
        n -= 1;
        let out = build(n)?;
        if out.len() + overhead <= target {
            return Ok(out);
        }
    }
    Ok(best)
}

pub(crate) fn size_class(len: usize) -> u64 {
    match len {
        0..=256 => 0,
        257..=1024 => 1,
        1025..=4096 => 2,
        4097..=16384 => 3,
        16385..=65536 => 4,
        65537..=262144 => 5,
        _ => 6,
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

/// The receive window for counters that arrive out of order.
/// The veto window of a staged locator update (locator draft, "Staged
/// updates and the veto window"): 24 hours.
pub const VETO_WINDOW_SECS: u64 = 24 * 3600;

/// One-time keys kept published (core draft, "One-time prekey spool").
pub const SPOOL_SIZE: usize = 8;

/// The skipped-key window (core draft, "Skipped keys": 1000 keys, kept
/// for 7 days).
const RECV_WINDOW: u64 = 1000;
const SKIPPED_KEY_DAYS: u64 = 7;

/// The HTTPS rekey cadence: 32 messages or 7 days (core draft,
/// "Cadence"; bearer capabilities fields 4 and 6).

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(Error::Crypto("odd hex length".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| Error::Crypto(e.to_string())))
        .collect()
}

/// Seals and opens a message without a store, for tests and tools.
pub fn key_schedule_for(
    me: &AccountId,
    peer: &AccountId,
    ss_intro: &[u8; 64],
    ss_psk: &[u8; 32],
) -> KeySchedule {
    key_schedule(me, peer, ss_intro, ss_psk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let base =
            std::env::temp_dir().join(format!("stillpost-client-test-{}", std::process::id()));
        let cfg_a = Config::new(base.join("a"), "a").with_home("http://127.0.0.1");
        let cfg_b = Config::new(base.join("b"), "b").with_home("http://127.0.0.1");
        let (mut a, _phrase_a) = Client::setup(cfg_a).unwrap();
        let (mut b, _phrase_b) = Client::setup(cfg_b).unwrap();
        let a_id = a.as_peer().unwrap();
        let b_id = b.as_peer().unwrap();
        let b_kem = b.identity.device_kem_public().unwrap();
        let psk = [0u8; 32];
        let ct = a.start_session(&b_id, &b_kem, &psk).unwrap();
        b.accept_session(&a_id, &ct, &psk).unwrap();
        let env = a.seal(&b_id, b"hello").unwrap();
        let got = b.open_envelope(&a_id, &env).unwrap();
        assert_eq!(got.content_type, 1);
        assert_eq!(got.payload, b"hello");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn envelope_file_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "stillpost-envelope-file-{}.pamp",
            std::process::id()
        ));
        let file = pamp::EnvelopeFile {
            version: 1,
            entries: vec![pamp::EnvelopeEntry {
                mailbox_token: [0x11; 32],
                size_class: 0,
                time_class: 0,
                body: vec![0xaa; 4],
                nonce: [0x22; 12],
            }],
            signature: Vec::new(),
        };
        Client::write_envelope_file(&path, &file).unwrap();
        let read = Client::read_envelope_file(&path).unwrap();
        assert_eq!(read, file);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn ratchet_window_replay_and_heal() {
        let base =
            std::env::temp_dir().join(format!("stillpost-client-ratchet-{}", std::process::id()));
        let (mut a, _) =
            Client::setup(Config::new(base.join("a"), "a").with_home("http://127.0.0.1")).unwrap();
        let (mut b, _) =
            Client::setup(Config::new(base.join("b"), "b").with_home("http://127.0.0.1")).unwrap();
        let a_id = a.as_peer().unwrap();
        let b_id = b.as_peer().unwrap();
        let kem = b.identity.device_kem_public().unwrap();
        let psk = [0u8; 32];
        let ct = a.start_session(&b_id, &kem, &psk).unwrap();
        b.accept_session(&a_id, &ct, &psk).unwrap();

        let e0 = a.seal(&b_id, b"zero").unwrap();
        let e1 = a.seal(&b_id, b"one").unwrap();
        let e2 = a.seal(&b_id, b"two").unwrap();

        // Third first, then the two skipped counters.
        assert_eq!(b.open_envelope(&a_id, &e2).unwrap().payload, b"two");
        assert_eq!(b.open_envelope(&a_id, &e0).unwrap().payload, b"zero");
        assert_eq!(b.open_envelope(&a_id, &e1).unwrap().payload, b"one");
        // A replay of a used counter and nonce is rejected.
        assert!(b.open_envelope(&a_id, &e2).is_err());

        let secret = [9u8; 64];
        a.heal_session(&b_id, &secret).unwrap();
        b.heal_session(&a_id, &secret).unwrap();
        let _ = std::fs::remove_dir_all(base);
    }
}

#[cfg(test)]
mod shaping_tests {
    use super::*;

    #[test]
    fn bodies_fill_their_buckets() {
        for content_len in [0usize, 10, 200, 900, 3000, 20_000] {
            for overhead in [0usize, 1700] {
                let out = pad_to_bucket(overhead, |n| {
                    Ok(vec![0u8; content_len + 30 + n + if n > 23 { 2 } else { 0 }])
                })
                .unwrap();
                let total = out.len() + overhead;
                let target = BUCKETS
                    .iter()
                    .copied()
                    .find(|b| *b >= content_len + 30 + overhead)
                    .unwrap();
                assert!(
                    total <= target && target - total <= 2,
                    "{content_len} {overhead}: {total} vs {target}"
                );
            }
        }
    }
}
