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
use pamp::crypto::RootPublicKey;
use pamp::{
    AccountId, DepositRequest, Envelope, FetchRequest, KeySchedule, RecipientId, key_schedule,
    mailbox_key_epoch0, mailbox_token as session_token,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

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
    /// Relay base URL, for example `https://relay.example`.
    pub relay: String,
    /// Directory for the client store.
    pub storage: PathBuf,
    /// Human-readable name for this device.
    pub device_name: String,
}

impl Config {
    pub fn new(
        relay: impl Into<String>,
        storage: impl Into<PathBuf>,
        device_name: impl Into<String>,
    ) -> Self {
        Config {
            relay: relay.into(),
            storage: storage.into(),
            device_name: device_name.into(),
        }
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
    pub k_chain: String,
    pub send_counter: u64,
    pub recv_counter: u64,
    /// Chains for counters skipped by an out-of-order arrival.
    #[serde(default)]
    pub skipped: Vec<(u64, String)>,
    /// Recent `(counter, nonce)` pairs, to reject a replay.
    #[serde(default)]
    pub replay: Vec<(u64, String)>,
}

impl Session {
    fn new(peer: &AccountId, keys: &KeySchedule) -> Self {
        Session {
            peer: hex_encode(peer),
            k_root: hex_encode(&keys.k_root),
            k_chain: hex_encode(&keys.k_chain),
            send_counter: 0,
            recv_counter: 0,
            skipped: Vec::new(),
            replay: Vec::new(),
        }
    }

    fn chain(&self) -> Result<[u8; 64]> {
        hex_decode(&self.k_chain)?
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
        let client = Client {
            identity: Identity::enroll(&config.device_name, &authority.public())?,
            config,
            sessions: BTreeMap::new(),
            outbox: Vec::new(),
            contacts: BTreeMap::new(),
            rooms: BTreeMap::new(),
            channel_posts: Vec::new(),
            messages: Vec::new(),
            pinned_home_key: None,
            device_capability: None,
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
        let state: State = serde_json::from_str(&raw)?;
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
        }
    }

    /// Writes the client state to disk.
    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.config.storage)?;
        let state = self.state();
        let raw = serde_json::to_string_pretty(&state)?;
        fs::write(state_path(&self.config.storage), raw)?;
        Ok(())
    }

    /// Opens a session with a peer from the intro KEM secret and the
    /// optional pairing PSK.
    pub fn open_session(
        &mut self,
        peer: &AccountId,
        ss_intro: &[u8; 64],
        ss_psk: &[u8; 32],
    ) -> Result<&Session> {
        let me = self.identity.account_bytes()?;
        // Both sides must derive the same key schedule, so order the
        // accounts canonically.
        let (a, b) = if me <= *peer {
            (me, *peer)
        } else {
            (*peer, me)
        };
        let keys = key_schedule(&a, &b, ss_intro, ss_psk);
        let key = hex_encode(peer);
        self.sessions.insert(key.clone(), Session::new(peer, &keys));
        self.save()?;
        self.sessions.get(&key).ok_or_else(|| Error::NotFound(key))
    }

    /// Starts a session with a peer from their intro KEM key. Returns the
    /// hybrid ciphertext to send in the first message.
    pub fn start_session(
        &mut self,
        peer: &AccountId,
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
        peer: &AccountId,
        ct: &[u8],
        psk: &[u8; 32],
    ) -> Result<&Session> {
        let sk = self.identity.device_kem_secret()?;
        let ss = pamp::crypto::kem_decapsulate(&sk, ct)?;
        self.open_session(peer, &ss, psk)
    }

    /// Seals one text message for a peer and queues its envelope.
    pub fn seal(&mut self, peer: &AccountId, plaintext: &[u8]) -> Result<Envelope> {
        let content = pamp::Content {
            content_type: 1,
            payload: plaintext.to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
        };
        self.seal_content(peer, content)
    }

    /// Seals one content item for a peer and queues its envelope.
    pub fn seal_content(&mut self, peer: &AccountId, content: pamp::Content) -> Result<Envelope> {
        use rand::RngCore;
        let key = hex_encode(peer);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key.clone()))?;

        let chain = session.chain()?;
        let (k_msg, k_mac) = pamp::message_keys(&chain);
        let counter = session.send_counter;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&counter.to_be_bytes()[4..]);
        rand::rngs::OsRng.fill_bytes(&mut nonce[4..]);

        let content_bytes = content.encode()?;
        let fill: Vec<u8> = Vec::new();
        let mac = pamp::message_mac(&k_mac, counter, &nonce, &content_bytes, &fill);
        let sealed = pamp::SealedBody {
            counter,
            nonce,
            mac,
            content,
            fill,
        };
        let plaintext = sealed.encode()?;
        let cipher = Aes256Gcm::new_from_slice(&k_msg).map_err(|e| Error::Crypto(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .map_err(|e| Error::Crypto(e.to_string()))?;

        // The counter and the nonce travel before the ciphertext, so the
        // receiver can pick the right chain and open the body before it
        // reads the map. The map repeats both and the receiver checks them.
        let mut body = Vec::with_capacity(20 + ciphertext.len());
        body.extend_from_slice(&counter.to_be_bytes());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&ciphertext);

        let mailbox_token = provisional_mailbox_token(peer);
        let envelope = Envelope {
            mailbox_token,
            size_class: size_class(body.len()),
            time_class: 0,
            body,
        };

        session.k_chain = hex_encode(&pamp::chain_advance(&chain));
        session.send_counter += 1;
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
        peer: &AccountId,
        envelope: &Envelope,
    ) -> Result<pamp::Content> {
        let key = hex_encode(peer);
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
            session.chain()?
        } else if counter < session.recv_counter {
            let pos = session
                .skipped
                .iter()
                .position(|(c, _)| *c == counter)
                .ok_or_else(|| Error::Crypto("counter outside the window".into()))?;
            let (_, stored) = session.skipped.remove(pos);
            let bytes = hex_decode(&stored)?;
            bytes
                .try_into()
                .map_err(|_| Error::Crypto("chain size".into()))?
        } else {
            if counter - session.recv_counter > RECV_WINDOW {
                return Err(Error::Crypto("counter outside the window".into()));
            }
            let mut c = session.chain()?;
            let mut k = session.recv_counter;
            while k < counter {
                session.skipped.push((k, hex_encode(&c)));
                c = pamp::chain_advance(&c);
                k += 1;
            }
            c
        };

        let (k_msg, k_mac) = pamp::message_keys(&chain);
        let cipher = Aes256Gcm::new_from_slice(&k_msg).map_err(|e| Error::Crypto(e.to_string()))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), &envelope.body[20..])
            .map_err(|e| Error::Crypto(e.to_string()))?;

        let sealed = pamp::SealedBody::decode(&plaintext)?;
        if sealed.nonce != nonce || sealed.counter != counter {
            return Err(Error::Crypto("header mismatch".into()));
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

        if counter >= session.recv_counter {
            session.k_chain = hex_encode(&pamp::chain_advance(&chain));
            session.recv_counter = counter + 1;
        }
        session.replay.push((counter, nonce_hex));
        let floor = session.recv_counter.saturating_sub(RECV_WINDOW);
        session.skipped.retain(|(c, _)| *c >= floor);
        session.replay.retain(|(c, _)| *c >= floor);
        self.save()?;
        Ok(sealed.content)
    }

    /// Mixes a rekey secret into this session's chain, as the healing step
    /// in the core document defines. Drops skipped keys and replay state.
    pub fn heal_session(&mut self, peer: &AccountId, secret: &[u8; 64]) -> Result<()> {
        let key = hex_encode(peer);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key))?;
        let chain = session.chain()?;
        session.k_chain = hex_encode(&pamp::heal(&chain, secret));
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

    fn session_of(&self, peer: &AccountId) -> Result<&Session> {
        self.sessions
            .get(&hex_encode(peer))
            .ok_or_else(|| Error::NotFound("no session with this peer".into()))
    }

    /// The draft-00 session mailbox token at epoch 0, keyed by the
    /// session's root key, with `recipient` naming the side that fetches
    /// the mailbox, so each direction of a session has its own token
    /// (relay draft, "Mailbox token").
    fn session_mailbox(&self, peer: &AccountId, recipient: &AccountId) -> Result<[u8; 32]> {
        let session = self.session_of(peer)?;
        let k_root: [u8; 64] = hex_decode(&session.k_root)?
            .try_into()
            .map_err(|_| Error::Crypto("root key size".into()))?;
        let k_mbox = mailbox_key_epoch0(&k_root);
        let home_id = self.pinned_home_id()?;
        Ok(session_token(
            &k_mbox,
            &RecipientId::Account(*recipient),
            &home_id,
            0,
        ))
    }

    /// The token of the PEER's receiving mailbox for the session.
    fn peer_mailbox_token(&self, peer: &AccountId) -> Result<[u8; 32]> {
        self.session_mailbox(peer, peer)
    }

    /// The token of MY receiving mailbox for the session with `peer`.
    fn my_mailbox_token(&self, peer: &AccountId) -> Result<[u8; 32]> {
        let me = self.identity.account_bytes()?;
        self.session_mailbox(peer, &me)
    }

    /// Creates the mailbox this device fetches for the session with
    /// `peer`, bound to this device's capability (relay draft,
    /// "capability-issue": first claim wins, so the recipient creates
    /// each mailbox before announcing its epoch).
    pub fn register_session_mailbox(
        &mut self,
        peer: &AccountId,
        transport: &dyn Transport,
    ) -> Result<()> {
        self.ensure_home_pin(transport)?;
        let token = self.my_mailbox_token(peer)?;
        let dev = self.device_capability()?;
        transport.capability_issue(&token, 2, 0, &capability_hash(&dev), &dev)
    }

    /// Issues a deposit capability for the session mailbox this device
    /// fetches with `peer`, and returns the raw capability to hand to
    /// the peer out of band (relay draft, "capability-issue", deposit
    /// scope). The home stores only its hash.
    pub fn issue_deposit_capability(
        &mut self,
        peer: &AccountId,
        transport: &dyn Transport,
    ) -> Result<[u8; 32]> {
        self.ensure_home_pin(transport)?;
        let token = self.my_mailbox_token(peer)?;
        let dev = self.device_capability()?;
        let mut cap = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut cap);
        transport.capability_issue(&token, 1, 0, &capability_hash(&cap), &dev)?;
        Ok(cap)
    }

    /// The deposit request for a queued envelope. The mailbox token is the
    /// same one the envelope carries, so an ack can find it again.
    pub fn deposit_request(&self, item: &OutboxItem) -> Result<DepositRequest> {
        let peer = hex_decode(&item.peer)?;
        let peer: AccountId = peer
            .try_into()
            .map_err(|_| Error::Crypto("peer account id size".into()))?;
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
    pub fn fetch_request(&self, peer: &AccountId, from_counter: u64) -> Result<FetchRequest> {
        let token = self.my_mailbox_token(peer)?;
        Ok(FetchRequest {
            mailbox_token: token,
            // The HTTPS binding carries the capability in the header only.
            capability: None,
            from_counter,
        })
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
        let content = pamp::Content {
            content_type,
            payload: payload.to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id,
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
        self.outbox.pop();
        self.messages.push(StoredMessage {
            peer: hex_encode(peer),
            direction: "out".into(),
            content_type,
            payload_hex: hex_encode(payload),
            at: now_secs(),
            parent_id,
        });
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

    /// Sends one call-control item. `action` is 0 offer, 1 answer, 2 ice
    /// or 3 hangup. The media stays with the call engine.
    pub fn send_call(
        &mut self,
        peer: &AccountId,
        action: u64,
        sdp: &str,
        candidates: &[Vec<u8>],
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        let call = pamp::CallControl {
            action,
            sdp: sdp.to_string(),
            candidates: candidates.to_vec(),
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
        self.ensure_home_pin(transport)?;
        let req = self.fetch_request(peer, 0)?;
        let resp = transport.fetch(&req, capability)?;
        let mut out = Vec::new();
        for fetched in resp.envelopes {
            let content = self.open_envelope(peer, &fetched.envelope)?;
            self.messages.push(StoredMessage {
                peer: hex_encode(peer),
                direction: "in".into(),
                content_type: content.content_type,
                payload_hex: hex_encode(&content.payload),
                at: now_secs(),
                parent_id: content.parent_id,
            });
            if content.content_type == 1 {
                if let Ok(text) = String::from_utf8(content.payload.clone()) {
                    out.push(text);
                }
            }
            transport.ack(&req.mailbox_token, capability, fetched.seq)?;
        }
        self.save()?;
        Ok(out)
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
        let mut roster = pamp::Roster {
            account_id: self.identity.account_bytes()?,
            version,
            devices: vec![entry],
            root_sig: Vec::new(),
            signer: 0,
            signer_device: None,
        };
        roster.root_sig = authority.sign(&roster.encode()?);
        Ok(roster)
    }

    /// Publishes a locator record at the relay.
    pub fn publish_locator(
        &self,
        record: &pamp::LocatorRecord,
        transport: &dyn Transport,
        proof: &[u8],
    ) -> Result<Vec<u8>> {
        transport.locator_publish(&record.encode()?, &record.root_sig, proof)
    }

    /// Resolves a contact token to a locator label.
    pub fn resolve_contact(
        &self,
        contact_token: &[u8],
        transport: &dyn Transport,
    ) -> Result<Vec<u8>> {
        transport.locator_resolve(contact_token)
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

    /// Builds this device's locator record, signed by the root key.
    pub fn locator(
        &self,
        authority: &RootAuthority,
        version: u64,
        home: pamp::HomeEntry,
    ) -> Result<pamp::LocatorRecord> {
        use rand::RngCore;
        let kem_pk = self.identity.device_kem_public()?;
        let mut contact_token = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut contact_token);
        let roster = self.roster(authority, version)?;
        let mut record = pamp::LocatorRecord {
            effective_time: None,
            account_id: self.identity.account_bytes()?,
            version,
            devices: vec![self.identity.device_bytes()?],
            homes: vec![home],
            intro_key: pamp::IntroKey {
                intro_kem_pk: pamp::HybridKemPk {
                    pk_x: kem_pk.x,
                    pk_ml: kem_pk.ml.clone(),
                },
                one_time: Vec::new(),
            },
            contact_token,
            issued_at: now_secs(),
            root_sig: Vec::new(),
            kt_proof: pamp::KtProof {
                tree_size: 0,
                inclusion: Vec::new(),
                consistency: Vec::new(),
                vrf_output: Vec::new(),
                witness_sigs: Vec::new(),
                vrf_proof: Vec::new(),
            },
            roster,
            signer: 0,
            signer_device: None,
            // 13: the root public key, so a first-contact sender can
            // verify the record; 14: the contact token's salt (locator
            // draft, "Schema" fields 13 and 14).
            root_pk: authority.public().to_bytes(),
            token_salt: [0u8; 16],
        };
        record.root_sig = authority.sign(&record.encode()?);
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

    /// Encrypts the sync payload and signs it with this device's key.
    pub fn sync_blob(&self, key: &[u8; 32]) -> Result<pamp::SyncBlob> {
        let payload = pamp::encode(&self.sync_payload().to_value())?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), payload.as_slice())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let mut blob_ct = nonce.to_vec();
        blob_ct.extend_from_slice(&ct);
        let signer = self.identity.device_sig_secret()?;
        let signature = pamp::crypto::device_sign(&signer, &blob_ct);
        Ok(pamp::SyncBlob {
            version: 1,
            payload_ct: blob_ct,
            signature,
            counter: now_secs(),
        })
    }

    /// Decrypts a sync blob.
    pub fn apply_sync(&self, blob: &pamp::SyncBlob, key: &[u8; 32]) -> Result<pamp::SyncPayload> {
        if blob.payload_ct.len() < 12 {
            return Err(Error::Crypto("short sync blob".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&blob.payload_ct[..12]),
                &blob.payload_ct[12..],
            )
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(pamp::SyncPayload::from_value(&pamp::decode(&plain)?)?)
    }

    /// Bearer capabilities for this client. Push is enabled.
    pub fn bearer_capabilities(&self) -> pamp::BearerCapabilities {
        pamp::BearerCapabilities {
            max_frame: 1 << 20,
            resume: true,
            push: true,
            rekey_cadence: 100,
            shaping_budget: 1 << 20,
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
        let conversations = self
            .contacts
            .values()
            .filter_map(|c| {
                let account = hex_decode(&c.account_id).ok()?;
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
        pamp::SyncPayload {
            conversations,
            watermarks: Vec::new(),
            settings: Vec::new(),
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

fn now_secs() -> u64 {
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
fn capability_hash(cap: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(cap);
    let out = h.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&out[..32]);
    hash
}

fn size_class(len: usize) -> u64 {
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
const RECV_WINDOW: u64 = 64;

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
        let cfg_a = Config::new("http://127.0.0.1", base.join("a"), "a");
        let cfg_b = Config::new("http://127.0.0.1", base.join("b"), "b");
        let (mut a, _phrase_a) = Client::setup(cfg_a).unwrap();
        let (mut b, _phrase_b) = Client::setup(cfg_b).unwrap();
        let a_id = a.identity.account_bytes().unwrap();
        let b_id = b.identity.account_bytes().unwrap();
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
            Client::setup(Config::new("http://127.0.0.1", base.join("a"), "a")).unwrap();
        let (mut b, _) =
            Client::setup(Config::new("http://127.0.0.1", base.join("b"), "b")).unwrap();
        let a_id = a.identity.account_bytes().unwrap();
        let b_id = b.identity.account_bytes().unwrap();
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
