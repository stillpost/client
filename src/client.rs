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

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pamp::{AccountId, DepositRequest, Envelope, FetchRequest, KeySchedule, key_schedule};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

/// This device's identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    /// The 48-octet account id, as hex.
    pub account_id: String,
    /// The 16-octet device id, as hex.
    pub device_id: String,
    /// The device name.
    pub name: String,
}

impl Identity {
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
}

impl Session {
    fn new(peer: &AccountId, keys: &KeySchedule) -> Self {
        Session {
            peer: hex_encode(peer),
            k_root: hex_encode(&keys.k_root),
            k_chain: hex_encode(&keys.k_chain),
            send_counter: 0,
            recv_counter: 0,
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

/// The client state that is written to disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    identity: Identity,
    sessions: BTreeMap<String, Session>,
    outbox: Vec<OutboxItem>,
    contacts: BTreeMap<String, Contact>,
    rooms: BTreeMap<String, String>,
    channel_posts: Vec<String>,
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
}

impl Client {
    /// Creates a new identity and an empty store.
    pub fn create(config: Config) -> Result<Self> {
        let mut account = [0u8; 48];
        let mut device = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut account);
        rand::rngs::OsRng.fill_bytes(&mut device);
        let client = Client {
            identity: Identity {
                account_id: hex_encode(&account),
                device_id: hex_encode(&device),
                name: config.device_name.clone(),
            },
            config,
            sessions: BTreeMap::new(),
            outbox: Vec::new(),
            contacts: BTreeMap::new(),
            rooms: BTreeMap::new(),
            channel_posts: Vec::new(),
        };
        client.save()?;
        Ok(client)
    }

    /// Loads a client from `config.storage/client.json`.
    pub fn load(config: Config) -> Result<Self> {
        let path = state_path(&config.storage);
        let raw = fs::read_to_string(&path)?;
        let state: State = serde_json::from_str(&raw)?;
        Ok(Client {
            config,
            identity: state.identity,
            sessions: state.sessions,
            outbox: state.outbox,
            contacts: state.contacts,
            rooms: state.rooms,
            channel_posts: state.channel_posts,
        })
    }

    /// Loads a client, or creates one when the store does not exist.
    pub fn open(config: Config) -> Result<Self> {
        if state_path(&config.storage).exists() {
            Self::load(config)
        } else {
            Self::create(config)
        }
    }

    /// Writes the client state to disk.
    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(&self.config.storage)?;
        let state = State {
            identity: self.identity.clone(),
            sessions: self.sessions.clone(),
            outbox: self.outbox.clone(),
            contacts: self.contacts.clone(),
            rooms: self.rooms.clone(),
            channel_posts: self.channel_posts.clone(),
        };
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

    /// Seals one message for a peer and queues its envelope.
    pub fn seal(&mut self, peer: &AccountId, plaintext: &[u8]) -> Result<Envelope> {
        let key = hex_encode(peer);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key.clone()))?;

        let chain = session.chain()?;
        let (k_msg, _) = pamp::message_keys(&chain);
        let counter = session.send_counter;
        let nonce = nonce_for(counter);
        let cipher = Aes256Gcm::new_from_slice(&k_msg).map_err(|e| Error::Crypto(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|e| Error::Crypto(e.to_string()))?;

        let mut body = Vec::with_capacity(8 + ciphertext.len());
        body.extend_from_slice(&counter.to_be_bytes());
        body.extend_from_slice(&ciphertext);

        let mailbox_token = mailbox_token(peer, counter);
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

    /// Opens one received envelope from a peer.
    pub fn open_envelope(&mut self, peer: &AccountId, envelope: &Envelope) -> Result<Vec<u8>> {
        let key = hex_encode(peer);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| Error::NotFound(key))?;

        let chain = session.chain()?;
        let (k_msg, _) = pamp::message_keys(&chain);
        let nonce = nonce_for(session.recv_counter);
        let cipher = Aes256Gcm::new_from_slice(&k_msg).map_err(|e| Error::Crypto(e.to_string()))?;
        if envelope.body.len() < 8 {
            return Err(Error::Crypto("short envelope".into()));
        }
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), &envelope.body[8..])
            .map_err(|e| Error::Crypto(e.to_string()))?;

        session.k_chain = hex_encode(&pamp::chain_advance(&chain));
        session.recv_counter += 1;
        self.save()?;
        Ok(plaintext)
    }

    /// The deposit request for a queued envelope.
    pub fn deposit_request(&self, item: &OutboxItem) -> Result<DepositRequest> {
        let peer = hex_decode(&item.peer)?;
        let capability = capability_for(&peer);
        Ok(DepositRequest {
            mailbox_token: mailbox_token_from(&peer, 0),
            capability,
            envelope: Envelope::decode(&hex_decode(&item.envelope_hex)?)?,
        })
    }

    /// A fetch request for a peer mailbox.
    pub fn fetch_request(&self, peer: &AccountId, from_counter: u64) -> FetchRequest {
        FetchRequest {
            mailbox_token: mailbox_token(peer, from_counter),
            from_counter,
        }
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

    /// Seals one text message and deposits it at the relay.
    pub fn send_text(
        &mut self,
        peer: &AccountId,
        text: &str,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<DepositAck> {
        let content = pamp::Content {
            content_type: 1,
            payload: text.as_bytes().to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
        };
        let body = content.encode()?;
        self.seal(peer, &body)?;
        let item = self
            .outbox
            .last()
            .cloned()
            .ok_or_else(|| Error::NotFound("outbox".into()))?;
        let req = self.deposit_request(&item)?;
        let ack = transport.deposit(&req, capability)?;
        self.outbox.pop();
        self.save()?;
        Ok(ack)
    }

    /// Fetches, opens, and acknowledges every message from a peer.
    pub fn receive_from(
        &mut self,
        peer: &AccountId,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<Vec<String>> {
        let me = self.identity.account_bytes()?;
        let req = self.fetch_request(&me, 0);
        let resp = transport.fetch(&req, capability)?;
        let mut out = Vec::new();
        for fetched in resp.envelopes {
            let plain = self.open_envelope(peer, &fetched.envelope)?;
            if let Ok(content) = pamp::Content::decode(&plain) {
                if content.content_type == 1 {
                    if let Ok(text) = String::from_utf8(content.payload) {
                        out.push(text);
                    }
                }
            }
            transport.ack(&fetched.envelope.mailbox_token, capability, fetched.seq)?;
        }
        Ok(out)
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

fn state_path(dir: &Path) -> PathBuf {
    dir.join("client.json")
}

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn mailbox_token(peer: &AccountId, counter: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pamp/mailbox/1");
    h.update(peer);
    h.update(counter.to_be_bytes());
    h.finalize().into()
}

fn mailbox_token_from(peer: &[u8], counter: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pamp/mailbox/1");
    h.update(peer);
    h.update(counter.to_be_bytes());
    h.finalize().into()
}

fn capability_for(peer: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pamp/deposit/1");
    h.update(peer);
    h.finalize().into()
}

fn size_class(len: usize) -> u64 {
    match len {
        0..=255 => 0,
        256..=1023 => 1,
        1024..=4095 => 2,
        4096..=16383 => 3,
        _ => 4,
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
        let mut a = Client::create(cfg_a).unwrap();
        let mut b = Client::create(cfg_b).unwrap();
        let a_id = a.identity.account_bytes().unwrap();
        let b_id = b.identity.account_bytes().unwrap();
        let intro = [7u8; 64];
        let psk = [0u8; 32];
        a.open_session(&b_id, &intro, &psk).unwrap();
        b.open_session(&a_id, &intro, &psk).unwrap();
        let env = a.seal(&b_id, b"hello").unwrap();
        let got = b.open_envelope(&a_id, &env).unwrap();
        assert_eq!(got, b"hello");
        let _ = std::fs::remove_dir_all(base);
    }
}
