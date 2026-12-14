//! Rooms end to end: the epoch tree of the groups draft, carried
//! through a delivery service that is an ordinary PAMP home.
//!
//! The -00 drafts define the tree, the commit map and the epoch key
//! schedule (groups draft), the profiles and the DS rules (rooms
//! draft), but no wire flow: how room messages, commits and new members
//! reach each other through the DS. This module pins one, for -01,
//! that needs no new relay operation:
//!
//! - **The DS is a PAMP home.** A room names it at creation (its URL and
//!   home key travel in the welcome). Everything a room puts there is an
//!   ordinary deposit, fetch or ack.
//! - **Mailboxes per member per epoch.** For each non-blank leaf `l` of
//!   epoch `e`, with `ctx = home-id || uint64be(l)`:
//!   `token = Export("pamp/room/mbox/1", ctx, 32)`,
//!   `read-cap = Export("pamp/room/read/1", ctx, 32)` and
//!   `deposit-cap = Export("pamp/room/deposit/1", ctx, 32)`, each
//!   `HKDF-Expand(K_exporter, label || ctx, 32)` of that epoch. The DS
//!   sees tokens that change every epoch and name no account, so it
//!   cannot count members across epochs or link a token to anyone
//!   (rooms draft, "Hidden membership"). The first member to reach an
//!   epoch creates every leaf's mailbox (first claim, under the derived
//!   read capability) so no deposit races its recipient.
//! - **The commit log.** One mailbox per epoch, with
//!   `ctx = home-id || "log"`, holds the commits that leave the epoch.
//!   The DS's sequence numbers order them: the lowest-sequence commit
//!   that authenticates wins and later ones for the same epoch are
//!   stale (rooms draft, "split brain ... lowest sequence"). Members do
//!   not ack it; the home's retention limit clears it. Two commits in
//!   one log are concurrency, not equivocation: equivocation is two
//!   members seeing different logs, which one log cannot show.
//! - **Room messages**: `room-message = {1: epoch, 2: nonce (12), 3:
//!   ciphertext, 4: tag (32)}`, the ciphertext AES-256-GCM under
//!   `K_aead` with the associated data `"pamp/room/app/1" ||
//!   uint64be(epoch)`, of `{1: sender account id, 2: content}`; the tag
//!   `HMAC-SHA-512(K_room_mac, "pamp/room/app/1" || uint64be(epoch) ||
//!   nonce || ciphertext)` cut to 32 bytes (the MAC-only profile,
//!   collective mode). The sender's identity is inside the ciphertext,
//!   so the DS does not see it.
//! - **Commit-log items**: `{1: tree-commit, 2: {node index: node public
//!   key}}`. The groups draft's commit map carries the wraps; the new
//!   public keys of the committer's path have to travel too.
//! - **The welcome** (content type 21, new for -01), sealed over each
//!   initial member's 1:1 session: `{1: room id, 2: leaf, 3: leaf
//!   secret, 4: the tree before the creation commit (array of node
//!   publics, empty bytes for blank), 5: commit-log item, 6: members
//!   [leaf, account id], 7: DS URL, 8: DS home key, 9: roster version}`.
//!   The creator picks the initial leaf secrets, so until each member
//!   self-updates the creator could compute its path: the automatic
//!   self-update (rooms draft, "Automatic self-update") is what heals
//!   it, and a member SHOULD self-update in its first epoch.
//!
//! Limits of this pass: the collective MAC-only profile only (not the
//! bounded mode's sender keys or the signed profile); the creation
//! commit is not MAC'd (the welcome is authenticated by the 1:1
//! session); the member list is fixed at creation (no add or remove
//! yet); DS takeover is not driven.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use pamp::cbor::{MapReader, Value, decode, encode};
use pamp::groups::{EpochKeys, EpochTree, MemberState, PathPublics, TreeCommit};
use rand::RngCore;
use sha2::{Digest, Sha512};

use crate::client::{Client, Error, Result};
use crate::transport::{HttpTransport, Transport};

/// The content type of a room welcome (new for -01).
pub const CT_ROOM_WELCOME: u64 = pamp::content::content_type::ROOM_WELCOME;

/// One member's view of a room.
#[derive(Clone, Debug)]
pub struct RoomState {
    pub room_id: [u8; 32],
    pub tree: EpochTree,
    pub me: MemberState,
    /// Leaf index to account id.
    pub members: BTreeMap<u64, Vec<u8>>,
    pub ds_url: String,
    pub ds_key: Vec<u8>,
    pub roster_version: u64,
    /// The previous epoch's tree and member state, kept so messages
    /// deposited just before a commit are still read.
    pub prev: Option<(EpochTree, MemberState)>,
}

/// A message read from a room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomMessage {
    pub sender: Vec<u8>,
    pub content: pamp::Content,
}

fn be(x: u64) -> [u8; 8] {
    x.to_be_bytes()
}

fn err(why: impl Into<String>) -> Error {
    Error::Pamp(why.into())
}

fn home_id_of(key: &[u8]) -> [u8; 32] {
    let mut id = [0u8; 32];
    id.copy_from_slice(&Sha512::digest(key)[..32]);
    id
}

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    home_id_of(cap)
}

fn arr32(v: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&v[..32]);
    out
}

/// A room mailbox at the DS: its token and two derived capabilities.
#[derive(Clone, Copy, Debug)]
struct RoomBox {
    token: [u8; 32],
    read: [u8; 32],
    deposit: [u8; 32],
}

fn room_box(keys: &EpochKeys, home_id: &[u8; 32], name: &[u8]) -> RoomBox {
    let mut ctx = home_id.to_vec();
    ctx.extend_from_slice(name);
    RoomBox {
        token: arr32(keys.export(b"pamp/room/mbox/1", &ctx, 32)),
        read: arr32(keys.export(b"pamp/room/read/1", &ctx, 32)),
        deposit: arr32(keys.export(b"pamp/room/deposit/1", &ctx, 32)),
    }
}

fn leaf_box(keys: &EpochKeys, home_id: &[u8; 32], leaf: u64) -> RoomBox {
    room_box(keys, home_id, &be(leaf))
}

fn log_box(keys: &EpochKeys, home_id: &[u8; 32]) -> RoomBox {
    room_box(keys, home_id, b"log")
}

fn app_tag(keys: &EpochKeys, epoch: u64, nonce: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&keys.room_mac).expect("any key length");
    mac.update(b"pamp/room/app/1");
    mac.update(&be(epoch));
    mac.update(nonce);
    mac.update(ct);
    arr32(mac.finalize().into_bytes().to_vec())
}

fn app_aad(epoch: u64) -> Vec<u8> {
    let mut aad = b"pamp/room/app/1".to_vec();
    aad.extend_from_slice(&be(epoch));
    aad
}

fn size_class(len: usize) -> Result<u64> {
    const CLASSES: [usize; 7] = [256, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576];
    CLASSES
        .iter()
        .position(|c| *c >= len)
        .map(|i| i as u64)
        .ok_or_else(|| err("room: a message does not fit class 6"))
}

// --- encodings ---

fn tree_value(tree: &EpochTree) -> Value {
    Value::Array(
        tree.nodes
            .iter()
            .map(|n| Value::Bytes(n.clone().unwrap_or_default()))
            .collect(),
    )
}

fn tree_from(room_id: [u8; 32], v: &Value) -> Result<EpochTree> {
    let Value::Array(items) = v else {
        return Err(err("room: the tree is not an array"));
    };
    let width = (items.len() as u64 + 1) / 2;
    if width == 0 || !width.is_power_of_two() || 2 * width - 1 != items.len() as u64 {
        return Err(err("room: the tree has the wrong number of nodes"));
    }
    let mut tree = EpochTree::new(room_id, width);
    tree.width = width;
    for (i, item) in items.iter().enumerate() {
        let Value::Bytes(b) = item else {
            return Err(err("room: a tree node is not bytes"));
        };
        tree.nodes[i] = if b.is_empty() { None } else { Some(b.clone()) };
    }
    Ok(tree)
}

fn member_value(me: &MemberState) -> Value {
    Value::Map(vec![
        (Value::Uint(1), Value::Uint(me.leaf)),
        (Value::Uint(2), Value::Uint(me.epoch)),
        (
            Value::Uint(3),
            Value::Map(
                me.secrets
                    .iter()
                    .map(|(n, s)| (Value::Uint(*n), Value::Bytes(s.to_vec())))
                    .collect(),
            ),
        ),
    ])
}

fn member_from(v: &Value) -> Result<MemberState> {
    let mut r = MapReader::new(v, "room member state")?;
    let leaf = r.uint(1)?;
    let epoch = r.uint(2)?;
    let Value::Map(m) = r.req(3)? else {
        return Err(err("room: secrets are not a map"));
    };
    let mut secrets = BTreeMap::new();
    for (k, s) in m {
        let (Value::Uint(n), Value::Bytes(b)) = (k, s) else {
            return Err(err("room: a secret entry is malformed"));
        };
        secrets.insert(
            *n,
            <[u8; 64]>::try_from(b.as_slice()).map_err(|_| err("room: a secret is 64 bytes"))?,
        );
    }
    r.finish()?;
    Ok(MemberState {
        leaf,
        epoch,
        secrets,
    })
}

fn publics_value(p: &PathPublics) -> Value {
    Value::Map(
        p.iter()
            .map(|(n, k)| (Value::Uint(*n), Value::Bytes(k.clone())))
            .collect(),
    )
}

fn publics_from(v: &Value) -> Result<PathPublics> {
    let Value::Map(m) = v else {
        return Err(err("room: path publics are not a map"));
    };
    let mut out = PathPublics::new();
    for (k, p) in m {
        let (Value::Uint(n), Value::Bytes(b)) = (k, p) else {
            return Err(err("room: a path public entry is malformed"));
        };
        out.insert(*n, b.clone());
    }
    Ok(out)
}

fn log_item(commit: &TreeCommit, publics: &PathPublics) -> Value {
    Value::Map(vec![
        (Value::Uint(1), commit.to_value()),
        (Value::Uint(2), publics_value(publics)),
    ])
}

fn log_item_from(v: &Value) -> Result<(TreeCommit, PathPublics)> {
    let mut r = MapReader::new(v, "room commit-log item")?;
    let commit = TreeCommit::from_value(r.req(1)?)?;
    let publics = publics_from(r.req(2)?)?;
    r.finish()?;
    Ok((commit, publics))
}

fn members_value(m: &BTreeMap<u64, Vec<u8>>) -> Value {
    Value::Array(
        m.iter()
            .map(|(l, id)| Value::Array(vec![Value::Uint(*l), Value::Bytes(id.clone())]))
            .collect(),
    )
}

fn members_from(v: &Value) -> Result<BTreeMap<u64, Vec<u8>>> {
    let Value::Array(items) = v else {
        return Err(err("room: members are not an array"));
    };
    let mut out = BTreeMap::new();
    for item in items {
        let Value::Array(pair) = item else {
            return Err(err("room: a member entry is not a pair"));
        };
        match pair.as_slice() {
            [Value::Uint(l), Value::Bytes(id)] => {
                out.insert(*l, id.clone());
            }
            _ => return Err(err("room: a member entry is malformed")),
        }
    }
    Ok(out)
}

impl RoomState {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), tree_value(&self.tree)),
            (Value::Uint(3), member_value(&self.me)),
            (Value::Uint(4), members_value(&self.members)),
            (Value::Uint(5), Value::Text(self.ds_url.clone())),
            (Value::Uint(6), Value::Bytes(self.ds_key.clone())),
            (Value::Uint(7), Value::Uint(self.roster_version)),
        ];
        if let Some((tree, me)) = &self.prev {
            m.push((
                Value::Uint(8),
                Value::Array(vec![tree_value(tree), member_value(me)]),
            ));
        }
        Value::Map(m)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "room state")?;
        let room_id: [u8; 32] = r.fixed(1)?;
        let tree = tree_from(room_id, r.req(2)?)?;
        let me = member_from(r.req(3)?)?;
        let members = members_from(r.req(4)?)?;
        let ds_url = r.opt_text(5)?.unwrap_or_default().to_string();
        let ds_key = r.bytes(6)?.to_vec();
        let roster_version = r.uint(7)?;
        let prev = match r.opt(8) {
            Some(Value::Array(pair)) if pair.len() == 2 => {
                Some((tree_from(room_id, &pair[0])?, member_from(&pair[1])?))
            }
            Some(_) => return Err(err("room: the previous epoch is malformed")),
            None => None,
        };
        r.finish()?;
        Ok(RoomState {
            room_id,
            tree,
            me,
            members,
            ds_url,
            ds_key,
            roster_version,
            prev,
        })
    }

    fn keys(&self) -> Result<EpochKeys> {
        Ok(self.me.epoch_keys(&self.tree)?)
    }

    fn home_id(&self) -> [u8; 32] {
        home_id_of(&self.ds_key)
    }

    fn ds(&self) -> HttpTransport {
        HttpTransport::new(self.ds_url.clone())
    }

    /// Creates every leaf mailbox and the commit log of the current
    /// epoch at the DS. Idempotent: a mailbox that exists already has
    /// these capabilities bound.
    fn ensure_mailboxes(&self) -> Result<()> {
        let keys = self.keys()?;
        let home = self.home_id();
        let ds = self.ds();
        let mut boxes: Vec<RoomBox> = self
            .members
            .keys()
            .map(|l| leaf_box(&keys, &home, *l))
            .collect();
        boxes.push(log_box(&keys, &home));
        for b in boxes {
            ds.capability_issue(&b.token, 2, 0, &cap_hash(&b.read), &b.read)?;
            ds.capability_issue(&b.token, 1, 0, &cap_hash(&b.deposit), &b.read)?;
        }
        Ok(())
    }

    /// Verifies a deposit acknowledgement under the DS key the welcome
    /// named (an empty signature is an edition-0 home and passes).
    fn verify_ack(
        &self,
        ack: &crate::transport::DepositAck,
        req: &pamp::DepositRequest,
    ) -> Result<()> {
        if ack.sig.is_empty() {
            return Ok(());
        }
        let pk = pamp::crypto::RootPublicKey::from_bytes(&self.ds_key)?;
        let input = pamp::ack_input(
            &self.home_id(),
            ack.seq,
            &req.envelope.body,
            ack.time_bucket,
            &req.mailbox_token,
        )?;
        pamp::crypto::root_verify(&pk, &input, &ack.sig)
            .map_err(|_| Error::Crypto("room: the DS acknowledgement does not verify".into()))
    }

    fn deposit(&self, b: &RoomBox, body: Vec<u8>) -> Result<()> {
        let req = pamp::DepositRequest {
            mailbox_token: b.token,
            capability: None,
            envelope: pamp::Envelope {
                mailbox_token: b.token,
                size_class: size_class(body.len())?,
                time_class: 0,
                body,
            },
        };
        let ack = self.ds().deposit(&req, &b.deposit)?;
        self.verify_ack(&ack, &req)
    }

    fn seal_message(&self, sender: &[u8], content: &pamp::Content) -> Result<Vec<u8>> {
        let keys = self.keys()?;
        let epoch = self.me.epoch;
        let plain = encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(sender.to_vec())),
            (Value::Uint(2), content.to_value()),
        ]))?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&keys.aead).map_err(|e| err(e.to_string()))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &app_aad(epoch),
                },
            )
            .map_err(|_| err("room: encryption failed"))?;
        let tag = app_tag(&keys, epoch, &nonce, &ct);
        Ok(encode(&Value::Map(vec![
            (Value::Uint(1), Value::Uint(epoch)),
            (Value::Uint(2), Value::Bytes(nonce.to_vec())),
            (Value::Uint(3), Value::Bytes(ct)),
            (Value::Uint(4), Value::Bytes(tag.to_vec())),
        ]))?)
    }
}

/// Opens a room message under one epoch's keys: the tag first, then the
/// AEAD. Returns `None` for anything that does not authenticate.
fn open_message(keys: &EpochKeys, epoch: u64, body: &[u8]) -> Option<RoomMessage> {
    let v = decode(body).ok()?;
    let mut r = MapReader::new(&v, "room-message").ok()?;
    if r.uint(1).ok()? != epoch {
        return None;
    }
    let nonce: [u8; 12] = r.fixed(2).ok()?;
    let ct = r.bytes(3).ok()?.to_vec();
    let tag: [u8; 32] = r.fixed(4).ok()?;
    r.finish().ok()?;
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&keys.room_mac).ok()?;
    mac.update(b"pamp/room/app/1");
    mac.update(&be(epoch));
    mac.update(&nonce);
    mac.update(&ct);
    mac.verify_truncated_left(&tag).ok()?;
    let cipher = Aes256Gcm::new_from_slice(&keys.aead).ok()?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &app_aad(epoch),
            },
        )
        .ok()?;
    let pv = decode(&plain).ok()?;
    let mut pr = MapReader::new(&pv, "room plaintext").ok()?;
    let sender = pr.bytes(1).ok()?.to_vec();
    let content = pamp::Content::from_value(pr.req(2).ok()?).ok()?;
    pr.finish().ok()?;
    Some(RoomMessage { sender, content })
}

impl Client {
    fn room_state(&self, room_id: &[u8; 32]) -> Result<RoomState> {
        let hex = self
            .room_states
            .get(&hex::encode(room_id))
            .ok_or_else(|| Error::NotFound("no such room".into()))?;
        RoomState::from_value(&decode(&hex::decode(hex).map_err(|e| err(e.to_string()))?)?)
    }

    fn put_room_state(&mut self, state: &RoomState) -> Result<()> {
        self.room_states.insert(
            hex::encode(state.room_id),
            hex::encode(encode(&state.to_value())?),
        );
        self.save()
    }

    /// The rooms this account is in, by id.
    pub fn room_ids(&self) -> Vec<[u8; 32]> {
        self.room_states
            .keys()
            .filter_map(|k| hex::decode(k).ok())
            .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .collect()
    }

    /// The members of a room: leaf index to account id.
    pub fn room_members(&self, room_id: &[u8; 32]) -> Result<BTreeMap<u64, Vec<u8>>> {
        Ok(self.room_state(room_id)?.members)
    }

    /// The room's current epoch.
    pub fn room_epoch(&self, room_id: &[u8; 32]) -> Result<u64> {
        Ok(self.room_state(room_id)?.me.epoch)
    }

    /// Creates a room with this account as leaf 0 and `members` (each
    /// with an open 1:1 session) as leaves 1.., at the DS `ds_url`. The
    /// creator builds the tree from fresh leaf secrets, commits epoch
    /// 1, creates the epoch's mailboxes, and sends each member its
    /// welcome over the 1:1 session through `transport` with the peer's
    /// deposit capability. Returns the room id.
    pub fn create_room_at(
        &mut self,
        members: &[pamp::AccountId],
        ds_url: &str,
        transport: &dyn Transport,
    ) -> Result<[u8; 32]> {
        let mut room_id = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut room_id);
        let ds_key = HttpTransport::new(ds_url).home_key()?;
        let n = members.len() as u64 + 1;
        let mut tree = EpochTree::new(room_id, n);
        let mut leaf_secrets = Vec::new();
        for leaf in 0..n {
            let mut s = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut s);
            let (_, pk) = pamp::groups::derive_keypair(&s)?;
            tree.set_leaf(leaf, pk.to_bytes())?;
            leaf_secrets.push(s);
        }
        let before = tree.clone();
        let mut me = MemberState::new(0, 0, leaf_secrets[0]);
        let mut fresh = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut fresh);
        let roster_version = 1;
        let out = pamp::groups::commit(&mut tree, &mut me, fresh, roster_version, 0)?;
        let mut roster = BTreeMap::new();
        roster.insert(0, self.account_id()?.to_vec());
        for (i, m) in members.iter().enumerate() {
            roster.insert(i as u64 + 1, m.to_vec());
        }
        let state = RoomState {
            room_id,
            tree,
            me,
            members: roster.clone(),
            ds_url: ds_url.trim_end_matches('/').to_string(),
            ds_key: ds_key.clone(),
            roster_version,
            prev: None,
        };
        state.ensure_mailboxes()?;
        self.put_room_state(&state)?;
        for (i, peer) in members.iter().enumerate() {
            let leaf = i as u64 + 1;
            let welcome = encode(&Value::Map(vec![
                (Value::Uint(1), Value::Bytes(room_id.to_vec())),
                (Value::Uint(2), Value::Uint(leaf)),
                (
                    Value::Uint(3),
                    Value::Bytes(leaf_secrets[leaf as usize].to_vec()),
                ),
                (Value::Uint(4), tree_value(&before)),
                (Value::Uint(5), log_item(&out.commit, &out.path_publics)),
                (Value::Uint(6), members_value(&roster)),
                (Value::Uint(7), Value::Text(state.ds_url.clone())),
                (Value::Uint(8), Value::Bytes(ds_key.clone())),
                (Value::Uint(9), Value::Uint(roster_version)),
            ]))?;
            let cap = self.peer_deposit_capability(peer)?;
            self.send_content(peer, CT_ROOM_WELCOME, &welcome, transport, &cap)?;
        }
        Ok(room_id)
    }

    /// Joins every room whose welcome has arrived over a 1:1 session
    /// (content type 21, already received by `receive_from`): processes
    /// the creation commit from the tree it was built on and stores the
    /// room. Returns the ids of the rooms joined.
    pub fn accept_room_welcomes(&mut self) -> Result<Vec<[u8; 32]>> {
        let pending: Vec<(String, Vec<u8>)> = self
            .messages
            .iter()
            .filter(|m| m.direction == "in" && m.content_type == CT_ROOM_WELCOME)
            .filter_map(|m| Some((m.peer.clone(), hex::decode(&m.payload_hex).ok()?)))
            .collect();
        let mut joined = Vec::new();
        for (from, payload) in pending {
            let v = decode(&payload)?;
            let mut r = MapReader::new(&v, "room welcome")?;
            let room_id: [u8; 32] = r.fixed(1)?;
            if self.room_states.contains_key(&hex::encode(room_id)) {
                continue;
            }
            let leaf = r.uint(2)?;
            let leaf_secret: [u8; 64] = r.fixed(3)?;
            let mut tree = tree_from(room_id, r.req(4)?)?;
            let (commit, publics) = log_item_from(r.req(5)?)?;
            let members = members_from(r.req(6)?)?;
            let ds_url = r.opt_text(7)?.unwrap_or_default().to_string();
            let ds_key = r.bytes(8)?.to_vec();
            let roster_version = r.uint(9)?;
            r.finish()?;
            // The welcome's sender must be the member at leaf 0, the
            // committer of the creation commit, and this account must be
            // the member at the leaf it was given.
            if members.get(&0).map(hex::encode) != Some(from.clone()) || commit.committer != 0 {
                return Err(Error::Crypto(
                    "room welcome: its sender is not the room's creator".into(),
                ));
            }
            if members.get(&leaf).map(|a| a.as_slice()) != Some(self.account_id()?.as_slice()) {
                return Err(Error::Crypto(
                    "room welcome: the leaf it gives is not this account's".into(),
                ));
            }
            let mut me = MemberState::new(leaf, 0, leaf_secret);
            pamp::groups::process_commit(&mut tree, &mut me, &commit, &publics)?;
            let state = RoomState {
                room_id,
                tree,
                me,
                members,
                ds_url,
                ds_key,
                roster_version,
                prev: None,
            };
            state.ensure_mailboxes()?;
            self.put_room_state(&state)?;
            joined.push(room_id);
        }
        Ok(joined)
    }

    /// Sends text to a room: one deposit per other member, into that
    /// member's mailbox of the current epoch.
    pub fn room_send(&mut self, room_id: &[u8; 32], text: &str) -> Result<()> {
        let state = self.room_state(room_id)?;
        let content = pamp::Content {
            content_type: 1,
            payload: text.as_bytes().to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        };
        let body = state.seal_message(&self.account_id()?, &content)?;
        let keys = state.keys()?;
        let home = state.home_id();
        for leaf in state.members.keys() {
            if *leaf == state.me.leaf {
                continue;
            }
            state.deposit(&leaf_box(&keys, &home, *leaf), body.clone())?;
        }
        Ok(())
    }

    /// Reads a room: messages in this member's mailbox of the previous
    /// and current epochs, then the commit log, advancing through every
    /// commit that authenticates (lowest sequence first) and reading
    /// each new epoch's mailbox in turn.
    pub fn room_receive(&mut self, room_id: &[u8; 32]) -> Result<Vec<RoomMessage>> {
        let mut state = self.room_state(room_id)?;
        let mut out = Vec::new();
        if let Some((tree, me)) = state.prev.clone() {
            let old = RoomState {
                tree,
                me,
                prev: None,
                ..state.clone()
            };
            out.extend(read_mailbox(&old)?);
        }
        loop {
            out.extend(read_mailbox(&state)?);
            match next_commit(&state)? {
                Some((commit, publics)) => {
                    let mut tree = state.tree.clone();
                    let mut me = state.me.clone();
                    pamp::groups::process_commit(&mut tree, &mut me, &commit, &publics)?;
                    state.prev = Some((state.tree.clone(), state.me.clone()));
                    state.tree = tree;
                    state.me = me;
                    state.roster_version = commit.roster_version;
                    state.ensure_mailboxes()?;
                    self.put_room_state(&state)?;
                }
                None => break,
            }
        }
        self.put_room_state(&state)?;
        Ok(out)
    }

    /// A self-update (rooms draft, "Automatic self-update"): a fresh
    /// leaf secret and path, committed to the current epoch's commit
    /// log under the epoch MAC. If another member's commit for the same
    /// epoch is lower in the log, that one wins and this one is
    /// dropped: the room advances through theirs instead. Returns the
    /// new epoch.
    pub fn room_self_update(&mut self, room_id: &[u8; 32]) -> Result<u64> {
        // Catch up first, so the commit leaves the latest epoch.
        self.room_receive(room_id)?;
        let state = self.room_state(room_id)?;
        let keys = state.keys()?;
        let home = state.home_id();
        let mut tree = state.tree.clone();
        let mut me = state.me.clone();
        let mut fresh = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut fresh);
        let mut out = pamp::groups::commit(&mut tree, &mut me, fresh, state.roster_version, 0)?;
        out.commit.mac_with(&keys.room_mac)?;
        state.deposit(
            &log_box(&keys, &home),
            encode(&log_item(&out.commit, &out.path_publics))?,
        )?;
        // Which commit won this epoch's log?
        let winner = next_commit(&state)?;
        let mine = winner
            .as_ref()
            .is_some_and(|(c, _)| c.root_binding == out.commit.root_binding);
        if mine {
            let next = RoomState {
                prev: Some((state.tree.clone(), state.me.clone())),
                tree,
                me,
                ..state
            };
            next.ensure_mailboxes()?;
            self.put_room_state(&next)?;
            Ok(next.me.epoch)
        } else {
            // Another commit was first: advance through it.
            self.room_receive(room_id)?;
            self.room_epoch(room_id)
        }
    }
}

/// Fetches, opens and acknowledges this member's mailbox of `state`'s
/// epoch. Envelopes that do not authenticate are acknowledged and
/// dropped.
fn read_mailbox(state: &RoomState) -> Result<Vec<RoomMessage>> {
    let keys = state.keys()?;
    let b = leaf_box(&keys, &state.home_id(), state.me.leaf);
    let ds = state.ds();
    let resp = ds.fetch(
        &pamp::FetchRequest {
            mailbox_token: b.token,
            capability: None,
            from_counter: 0,
        },
        &b.read,
    )?;
    let mut out = Vec::new();
    for f in resp.envelopes {
        if let Some(m) = open_message(&keys, state.me.epoch, &f.envelope.body) {
            out.push(m);
        }
        ds.ack(&b.token, &b.read, f.seq)?;
    }
    Ok(out)
}

/// The commit that leaves `state`'s epoch: the lowest-sequence entry of
/// the epoch's commit log that parses, names the next epoch and
/// authenticates under the epoch MAC. Entries are not acknowledged.
fn next_commit(state: &RoomState) -> Result<Option<(TreeCommit, PathPublics)>> {
    let keys = state.keys()?;
    let b = log_box(&keys, &state.home_id());
    let resp = state.ds().fetch(
        &pamp::FetchRequest {
            mailbox_token: b.token,
            capability: None,
            from_counter: 0,
        },
        &b.read,
    )?;
    let mut entries = resp.envelopes;
    entries.sort_by_key(|f| f.seq);
    for f in entries {
        let Ok(v) = decode(&f.envelope.body) else {
            continue;
        };
        let Ok((commit, publics)) = log_item_from(&v) else {
            continue;
        };
        if commit.epoch != state.me.epoch + 1 || commit.verify_mac(&keys.room_mac).is_err() {
            continue;
        }
        return Ok(Some((commit, publics)));
    }
    Ok(None)
}
