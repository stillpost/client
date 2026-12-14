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
//! Profiles and modes: MAC-only collective (default), MAC-only bounded
//! (a sender-epoch-key item, type 18, per sender per epoch, the first
//! one kept; messages then carry `HMAC(sending key,
//! "pamp/room/app-bounded/1" || ...)`), and signed (a device signature,
//! field 5 of the room message, over `"pamp/room/signed/1" || epoch ||
//! nonce || ct`, beside the collective tag; commits signed with the
//! composite key; member signers come from verified rosters).
//!
//! Membership: adds and removes ride commits. A commit-log item carries
//! `{3: [[leaf, account, leaf public, [signer keys]]], 4: [removed
//! leaf], 5: tag, 6: signature}`; the tree doubles when an add needs a
//! leaf past its width. A removed member sees the commit and stops.
//!
//! DS takeover: the creator's candidate list `[[url, home key]]` travels
//! in the welcome (fields 14, 15); a takeover commit names the next
//! index in field 8 and is posted to that candidate's log for the
//! epoch, where members look when the serving DS fails or holds no
//! commit. Pinned for -01: the list is authenticated by the 1:1 session
//! that carries the welcome, not by a separate owner signature.
//!
//! Not in this pass: the MLS interop profile and channels.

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
    /// The DS candidate list, `(URL, home key)` in priority order, as the
    /// creator set it (rooms draft, "Candidate list"); the current DS is
    /// `candidates[ds_index]`.
    pub candidates: Vec<(String, Vec<u8>)>,
    pub ds_index: u64,
    pub roster_version: u64,
    /// The previous epoch's tree and member state, kept so messages
    /// deposited just before a commit are still read.
    pub prev: Option<(EpochTree, MemberState)>,
    /// Set when a commit removed this member: the room is read-only
    /// history from then on.
    pub left: bool,
    /// `room_auth_mode`: collective (1) or bounded (2), fixed at creation.
    pub auth_mode: u64,
    /// Bounded mode: this member's sending key and the epoch it is for.
    pub own_key: Option<(u64, [u8; 32])>,
    /// Bounded mode: the first sending key each sender published, by
    /// (epoch, sender leaf as 8 big-endian bytes), for the current and
    /// previous epochs.
    pub peer_keys: BTreeMap<(u64, Vec<u8>), [u8; 32]>,
    /// `room_profile`: MAC-only (2) or signed (1), fixed at creation.
    pub profile: u64,
    /// Signed profile: each leaf's device signature keys, from the
    /// member's verified roster.
    pub signers: BTreeMap<u64, Vec<Vec<u8>>>,
    /// Each leaf's device id (leaves are per device).
    pub devices: BTreeMap<u64, [u8; 16]>,
}

fn devices_value(d: &BTreeMap<u64, [u8; 16]>) -> Value {
    Value::Array(
        d.iter()
            .map(|(l, id)| Value::Array(vec![Value::Uint(*l), Value::Bytes(id.to_vec())]))
            .collect(),
    )
}

fn devices_from(v: &Value) -> Result<BTreeMap<u64, [u8; 16]>> {
    let Value::Array(items) = v else {
        return Err(err("room: devices are not an array"));
    };
    let mut out = BTreeMap::new();
    for item in items {
        match item {
            Value::Array(p) => match p.as_slice() {
                [Value::Uint(l), Value::Bytes(id)] if id.len() == 16 => {
                    out.insert(*l, id.as_slice().try_into().expect("16 bytes"));
                }
                _ => return Err(err("room: a malformed device entry")),
            },
            _ => return Err(err("room: a malformed device entry")),
        }
    }
    Ok(out)
}

fn candidates_value(c: &[(String, Vec<u8>)]) -> Value {
    Value::Array(
        c.iter()
            .map(|(u, k)| Value::Array(vec![Value::Text(u.clone()), Value::Bytes(k.clone())]))
            .collect(),
    )
}

fn candidates_from(v: &Value) -> Result<Vec<(String, Vec<u8>)>> {
    let Value::Array(items) = v else {
        return Err(err("room: candidates are not an array"));
    };
    items
        .iter()
        .map(|i| match i {
            Value::Array(p) => match p.as_slice() {
                [Value::Text(u), Value::Bytes(k)] => Ok((u.clone(), k.clone())),
                _ => Err(err("room: a malformed DS candidate")),
            },
            _ => Err(err("room: a malformed DS candidate")),
        })
        .collect()
}

impl RoomState {
    /// This state moved to DS candidate `index`.
    fn at_candidate(&self, index: u64) -> Option<RoomState> {
        let (url, key) = self.candidates.get(index as usize)?.clone();
        Some(RoomState {
            ds_url: url,
            ds_key: key,
            ds_index: index,
            ..self.clone()
        })
    }
}

/// The signed room profile: per-message and per-commit signatures.
pub const SIGNED: u64 = pamp::rooms::room_profile::SIGNED;
/// The deniable MAC-only room profile (the default).
pub const MAC_ONLY: u64 = pamp::rooms::room_profile::MAC_ONLY;

fn signers_value(s: &BTreeMap<u64, Vec<Vec<u8>>>) -> Value {
    Value::Array(
        s.iter()
            .map(|(l, pks)| {
                Value::Array(vec![
                    Value::Uint(*l),
                    Value::Array(pks.iter().map(|p| Value::Bytes(p.clone())).collect()),
                ])
            })
            .collect(),
    )
}

fn pk_list(v: &Value) -> Result<Vec<Vec<u8>>> {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|p| match p {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(err("room: a signer key is not bytes")),
            })
            .collect(),
        _ => Err(err("room: signer keys are not an array")),
    }
}

fn signers_from(v: &Value) -> Result<BTreeMap<u64, Vec<Vec<u8>>>> {
    let Value::Array(items) = v else {
        return Err(err("room: signers are not an array"));
    };
    let mut out = BTreeMap::new();
    for item in items {
        match item {
            Value::Array(pair) if pair.len() == 2 => match &pair[0] {
                Value::Uint(l) => {
                    out.insert(*l, pk_list(&pair[1])?);
                }
                _ => return Err(err("room: a signer entry is malformed")),
            },
            _ => return Err(err("room: a signer entry is malformed")),
        }
    }
    Ok(out)
}

/// Whether `sig` over `msg` verifies under any of `pks`.
fn signed_by_any(pks: &[Vec<u8>], msg: &[u8], sig: &[u8]) -> bool {
    pks.iter().any(|pk| {
        pamp::crypto::DeviceSigPublicKey::from_bytes(pk)
            .and_then(|k| pamp::crypto::device_verify(&k, msg, sig))
            .is_ok()
    })
}

/// What a signed room message's signature covers:
/// `"pamp/room/signed/1" || uint64be(epoch) || nonce || ciphertext`.
fn signed_input(epoch: u64, nonce: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut m = b"pamp/room/signed/1".to_vec();
    m.extend_from_slice(&be(epoch));
    m.extend_from_slice(nonce);
    m.extend_from_slice(ct);
    m
}

/// The collective authenticity mode.
pub const COLLECTIVE: u64 = pamp::rooms::room_auth_mode::COLLECTIVE;
/// The bounded authenticity mode.
pub const BOUNDED: u64 = pamp::rooms::room_auth_mode::BOUNDED;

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

/// A member added by a commit: its leaf, account id and leaf public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Added {
    pub leaf: u64,
    pub account: Vec<u8>,
    pub public: Vec<u8>,
    /// Signed rooms: the member's device signature keys; empty otherwise.
    pub signers: Vec<Vec<u8>>,
    /// The device this leaf is (leaves are per device, pinned for -01).
    pub device: [u8; 16],
}

/// A commit-log item: `{1: tree-commit, 2: path publics, 3: [added
/// [leaf, account, public]], 4: [removed leaf], 5: tag}`. The tag is
/// `HMAC-SHA-512(K_room_mac, "pamp/room/log/1" || encode({1..4}))` cut
/// to 32 bytes, under the MAC of the epoch the commit leaves: the
/// commit's own MAC covers the tree, and this one also covers whose
/// leaves were added and removed (pinned for -01).
#[derive(Clone, Debug)]
struct LogItem {
    commit: TreeCommit,
    publics: PathPublics,
    added: Vec<Added>,
    removed: Vec<u64>,
    /// Signed profile: the committer's device signature over
    /// `"pamp/room/log/1" || encode({1..4})`, field 6.
    sig: Option<Vec<u8>>,
}

impl LogItem {
    fn body(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Uint(1), self.commit.to_value()),
            (Value::Uint(2), publics_value(&self.publics)),
            (
                Value::Uint(3),
                Value::Array(
                    self.added
                        .iter()
                        .map(|a| {
                            Value::Array(vec![
                                Value::Uint(a.leaf),
                                Value::Bytes(a.account.clone()),
                                Value::Bytes(a.public.clone()),
                                Value::Array(
                                    a.signers.iter().map(|p| Value::Bytes(p.clone())).collect(),
                                ),
                                Value::Bytes(a.device.to_vec()),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                Value::Uint(4),
                Value::Array(self.removed.iter().map(|l| Value::Uint(*l)).collect()),
            ),
        ]
    }

    fn tag(&self, room_mac: &[u8; 32]) -> Result<[u8; 32]> {
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(room_mac).expect("any key length");
        mac.update(b"pamp/room/log/1");
        mac.update(&encode(&Value::Map(self.body()))?);
        Ok(arr32(mac.finalize().into_bytes().to_vec()))
    }

    fn signed_input(&self) -> Result<Vec<u8>> {
        let mut m = b"pamp/room/log/1".to_vec();
        m.extend_from_slice(&encode(&Value::Map(self.body()))?);
        Ok(m)
    }

    fn encode(&self, room_mac: &[u8; 32]) -> Result<Vec<u8>> {
        let mut m = self.body();
        m.push((Value::Uint(5), Value::Bytes(self.tag(room_mac)?.to_vec())));
        if let Some(sig) = &self.sig {
            m.push((Value::Uint(6), Value::Bytes(sig.clone())));
        }
        Ok(encode(&Value::Map(m))?)
    }

    /// Parses an item; `room_mac` is `None` for the creation commit in a
    /// welcome, which the 1:1 session authenticates.
    fn decode(v: &Value, room_mac: Option<&[u8; 32]>) -> Result<Self> {
        let mut r = MapReader::new(v, "room commit-log item")?;
        let commit = TreeCommit::from_value(r.req(1)?)?;
        let publics = publics_from(r.req(2)?)?;
        let mut added = Vec::new();
        for a in r.array(3)? {
            match a {
                Value::Array(t) => match t.as_slice() {
                    [
                        Value::Uint(l),
                        Value::Bytes(acc),
                        Value::Bytes(pk),
                        signers,
                        Value::Bytes(dev),
                    ] if dev.len() == 16 => added.push(Added {
                        leaf: *l,
                        account: acc.clone(),
                        public: pk.clone(),
                        signers: pk_list(signers)?,
                        device: dev.as_slice().try_into().expect("16 bytes"),
                    }),
                    _ => return Err(err("room: a malformed added member")),
                },
                _ => return Err(err("room: a malformed added member")),
            }
        }
        let mut removed = Vec::new();
        for l in r.array(4)? {
            match l {
                Value::Uint(l) => removed.push(*l),
                _ => return Err(err("room: a malformed removed leaf")),
            }
        }
        let tag: [u8; 32] = r.fixed(5)?;
        let sig = r.opt_bytes(6)?.map(<[u8]>::to_vec);
        r.finish()?;
        let item = LogItem {
            commit,
            publics,
            added,
            removed,
            sig,
        };
        if let Some(k) = room_mac {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(k).expect("any key length");
            mac.update(b"pamp/room/log/1");
            mac.update(&encode(&Value::Map(item.body()))?);
            mac.verify_truncated_left(&tag).map_err(|_| {
                Error::Crypto("room: a commit-log item does not authenticate".into())
            })?;
        }
        Ok(item)
    }

    /// Applies the item's roster changes to the tree and member list as
    /// they stood before the commit: the tree grows to fit, added leaves
    /// get their public keys, removed leaves and their paths are blanked.
    fn apply(
        &self,
        tree: &mut EpochTree,
        members: &mut BTreeMap<u64, Vec<u8>>,
        signers: &mut BTreeMap<u64, Vec<Vec<u8>>>,
        devices: &mut BTreeMap<u64, [u8; 16]>,
    ) -> Result<()> {
        for a in &self.added {
            while a.leaf >= tree.width {
                grow(tree);
            }
            if members.contains_key(&a.leaf) {
                return Err(err("room: an add names a leaf already in use"));
            }
            tree.set_leaf(a.leaf, a.public.clone())?;
            members.insert(a.leaf, a.account.clone());
            devices.insert(a.leaf, a.device);
            if !a.signers.is_empty() {
                signers.insert(a.leaf, a.signers.clone());
            }
        }
        for l in &self.removed {
            if members.remove(l).is_none() {
                return Err(err("room: a removal names an empty leaf"));
            }
            signers.remove(l);
            devices.remove(l);
            tree.blank_leaf(*l);
        }
        Ok(())
    }
}

/// Doubles a tree's width. In the array layout (leaf i at 2i, root at
/// width-1) every existing node keeps its index; the old tree becomes
/// the new root's left subtree.
fn grow(tree: &mut EpochTree) {
    let width = tree.width * 2;
    tree.nodes.resize((2 * width - 1) as usize, None);
    tree.width = width;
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
        if self.left {
            m.push((Value::Uint(9), Value::Bool(true)));
        }
        m.push((Value::Uint(10), Value::Uint(self.auth_mode)));
        m.push((Value::Uint(13), Value::Uint(self.profile)));
        m.push((Value::Uint(15), candidates_value(&self.candidates)));
        m.push((Value::Uint(16), Value::Uint(self.ds_index)));
        m.push((Value::Uint(17), devices_value(&self.devices)));
        if !self.signers.is_empty() {
            m.push((Value::Uint(14), signers_value(&self.signers)));
        }
        if let Some((e, k)) = &self.own_key {
            m.push((
                Value::Uint(11),
                Value::Array(vec![Value::Uint(*e), Value::Bytes(k.to_vec())]),
            ));
        }
        if !self.peer_keys.is_empty() {
            m.push((
                Value::Uint(12),
                Value::Array(
                    self.peer_keys
                        .iter()
                        .map(|((e, a), k)| {
                            Value::Array(vec![
                                Value::Uint(*e),
                                Value::Bytes(a.clone()),
                                Value::Bytes(k.to_vec()),
                            ])
                        })
                        .collect(),
                ),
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
        let left = r.opt_bool(9)?.unwrap_or(false);
        let auth_mode = r.opt_uint(10)?.unwrap_or(COLLECTIVE);
        let own_key = match r.opt(11) {
            Some(Value::Array(p)) => match p.as_slice() {
                [Value::Uint(e), Value::Bytes(k)] if k.len() == 32 => Some((*e, arr32(k.clone()))),
                _ => return Err(err("room: the own sending key is malformed")),
            },
            Some(_) => return Err(err("room: the own sending key is malformed")),
            None => None,
        };
        let mut peer_keys = BTreeMap::new();
        if let Some(Value::Array(items)) = r.opt(12) {
            for item in items {
                match item {
                    Value::Array(t) => match t.as_slice() {
                        [Value::Uint(e), Value::Bytes(a), Value::Bytes(k)] if k.len() == 32 => {
                            peer_keys.insert((*e, a.clone()), arr32(k.clone()));
                        }
                        _ => return Err(err("room: a sending key is malformed")),
                    },
                    _ => return Err(err("room: a sending key is malformed")),
                }
            }
        }
        let profile = r.opt_uint(13)?.unwrap_or(MAC_ONLY);
        let candidates = match r.opt(15) {
            Some(v) => candidates_from(v)?,
            None => vec![(ds_url.clone(), ds_key.clone())],
        };
        let ds_index = r.opt_uint(16)?.unwrap_or(0);
        let devices = match r.opt(17) {
            Some(v) => devices_from(v)?,
            None => BTreeMap::new(),
        };
        let signers = match r.opt(14) {
            Some(v) => signers_from(v)?,
            None => BTreeMap::new(),
        };
        r.finish()?;
        Ok(RoomState {
            room_id,
            tree,
            me,
            members,
            ds_url,
            ds_key,
            candidates,
            ds_index,
            roster_version,
            prev,
            left,
            auth_mode,
            own_key,
            peer_keys,
            profile,
            signers,
            devices,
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

    /// Deposits at the DS and returns the receipted sequence.
    fn deposit(&self, b: &RoomBox, body: Vec<u8>) -> Result<u64> {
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
        self.verify_ack(&ack, &req)?;
        Ok(ack.seq)
    }

    fn seal_message(
        &self,
        sender: &[u8],
        content: &pamp::Content,
        bounded: Option<&[u8; 32]>,
        signer: Option<&pamp::crypto::DeviceSigSecretKey>,
    ) -> Result<Vec<u8>> {
        let keys = self.keys()?;
        let epoch = self.me.epoch;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        // The room message for a given fill length (field 4 of the
        // plaintext, inside the AEAD); padded to its bucket like every
        // envelope (shaping draft).
        let build = |n: usize| -> Result<Vec<u8>> {
            let mut fields = vec![
                (Value::Uint(1), Value::Bytes(sender.to_vec())),
                (Value::Uint(2), content.to_value()),
                // The sender's leaf: an account has a leaf per device,
                // and bounded keys and signers are per leaf (pinned for
                // -01).
                (Value::Uint(3), Value::Uint(self.me.leaf)),
            ];
            if n > 0 {
                fields.push((Value::Uint(4), Value::Bytes(vec![0u8; n])));
            }
            let plain = encode(&Value::Map(fields))?;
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
            let tag = match bounded {
                Some(k) => bounded_tag(k, epoch, &nonce, &ct),
                None => app_tag(&keys, epoch, &nonce, &ct),
            };
            let mut m = vec![
                (Value::Uint(1), Value::Uint(epoch)),
                (Value::Uint(2), Value::Bytes(nonce.to_vec())),
                (Value::Uint(3), Value::Bytes(ct.clone())),
                (Value::Uint(4), Value::Bytes(tag.to_vec())),
            ];
            // The signed profile: a device signature, field 5 (pinned
            // for -01), beside the collective tag that keeps outsiders
            // out. Its length is fixed, so a placeholder sizes the fill
            // and only the final build signs.
            if signer.is_some() {
                m.push((
                    Value::Uint(5),
                    Value::Bytes(vec![0u8; pamp::crypto::HYBRID_SIG_SIZE]),
                ));
            }
            Ok(encode(&Value::Map(m))?)
        };
        let padded = crate::client::pad_to_bucket(0, build)?;
        let Some(sk) = signer else {
            return Ok(padded);
        };
        // Replace the placeholder with the real signature over the final
        // ciphertext (same length, so the bucket holds).
        let v = decode(&padded)?;
        let Value::Map(mut m) = v else {
            return Err(err("room: a room message is a map"));
        };
        let ct = match &m[2].1 {
            Value::Bytes(b) => b.clone(),
            _ => return Err(err("room: a room message ciphertext is bytes")),
        };
        let sig = pamp::crypto::device_sign(sk, &signed_input(epoch, &nonce, &ct));
        m[4].1 = Value::Bytes(sig);
        Ok(encode(&Value::Map(m))?)
    }
}

/// The welcome for `leaf` (content type 21): the room as it stands
/// after the commit that admits the leaf, the tree before that commit,
/// and the commit itself.
fn welcome_value(
    after: &RoomState,
    leaf: u64,
    secret: &[u8; 64],
    before: &EpochTree,
    item: &LogItem,
    epoch_before: u64,
) -> Result<Vec<u8>> {
    Ok(encode(&Value::Map(vec![
        (Value::Uint(1), Value::Bytes(after.room_id.to_vec())),
        (Value::Uint(2), Value::Uint(leaf)),
        (Value::Uint(3), Value::Bytes(secret.to_vec())),
        (Value::Uint(4), tree_value(before)),
        (Value::Uint(5), decode(&item.encode(&[0u8; 32])?)?),
        (Value::Uint(6), members_value(&after.members)),
        (Value::Uint(7), Value::Text(after.ds_url.clone())),
        (Value::Uint(8), Value::Bytes(after.ds_key.clone())),
        (Value::Uint(9), Value::Uint(after.roster_version)),
        (Value::Uint(10), Value::Uint(epoch_before)),
        (Value::Uint(11), Value::Uint(after.auth_mode)),
        (Value::Uint(12), Value::Uint(after.profile)),
        (Value::Uint(13), signers_value(&after.signers)),
        (Value::Uint(14), candidates_value(&after.candidates)),
        (Value::Uint(15), Value::Uint(after.ds_index)),
        (Value::Uint(16), devices_value(&after.devices)),
    ]))?)
}

/// A decrypted room message, its tag not yet checked.
struct Opened {
    msg: RoomMessage,
    leaf: Option<u64>,
    nonce: [u8; 12],
    ct: Vec<u8>,
    tag: [u8; 32],
    sig: Option<Vec<u8>>,
}

/// Decrypts a room message under one epoch's AEAD key. The tag is
/// checked by the caller: under the collective key, or in bounded mode
/// under the sending key of the sender the plaintext names. Outsiders
/// fail here already, since the AEAD key is the epoch's.
fn open_message(keys: &EpochKeys, epoch: u64, body: &[u8]) -> Option<Opened> {
    let v = decode(body).ok()?;
    let mut r = MapReader::new(&v, "room-message").ok()?;
    if r.uint(1).ok()? != epoch {
        return None;
    }
    let nonce: [u8; 12] = r.fixed(2).ok()?;
    let ct = r.bytes(3).ok()?.to_vec();
    let tag: [u8; 32] = r.fixed(4).ok()?;
    let sig = r.opt_bytes(5).ok()?.map(<[u8]>::to_vec);
    r.finish().ok()?;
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
    let leaf = pr.opt_uint(3).ok()?;
    let _fill = pr.opt_bytes(4).ok()?;
    pr.finish().ok()?;
    Some(Opened {
        msg: RoomMessage { sender, content },
        leaf,
        nonce,
        ct,
        tag,
        sig,
    })
}

/// The bounded mode's tag: `HMAC-SHA-512(sending key,
/// "pamp/room/app-bounded/1" || uint64be(epoch) || nonce || ct)` cut to
/// 32 bytes (pinned for -01; the Tamarin model's `'pamp/room/app-bounded'`).
fn bounded_tag(key: &[u8; 32], epoch: u64, nonce: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(b"pamp/room/app-bounded/1");
    mac.update(&be(epoch));
    mac.update(nonce);
    mac.update(ct);
    arr32(mac.finalize().into_bytes().to_vec())
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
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

    /// The call base for a call in this room at its current epoch (calls
    /// draft: `HKDF-Expand(K_exporter, "pamp/call/1" || room-id, 64)`).
    /// Every member derives the same base; per-sender media keys and the
    /// hourly rotation follow from it in `pamp::calls`. A commit during
    /// the call changes the epoch, and members move to the new base.
    pub fn room_call_base(&self, room_id: &[u8; 32]) -> Result<pamp::calls::CallBase> {
        let state = self.room_state(room_id)?;
        if state.left {
            return Err(err("room: this account was removed"));
        }
        Ok(pamp::calls::CallBase::room(
            &state.keys()?.exporter,
            room_id,
        ))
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
        self.create_room_with(members, ds_url, transport, COLLECTIVE)
    }

    /// As [`Self::create_room_at`], choosing the MAC-only profile's
    /// authenticity mode: [`COLLECTIVE`] or [`BOUNDED`]. The mode is
    /// fixed for the room's life (rooms draft).
    pub fn create_room_with(
        &mut self,
        members: &[pamp::AccountId],
        ds_url: &str,
        transport: &dyn Transport,
        auth_mode: u64,
    ) -> Result<[u8; 32]> {
        if auth_mode != COLLECTIVE && auth_mode != BOUNDED {
            return Err(err("room: unknown authenticity mode"));
        }
        self.create_room_full(members, ds_url, transport, MAC_ONLY, auth_mode)
    }

    /// Creates a room under the signed profile: every message and commit
    /// carries a device signature, so group management and messages are
    /// attributable, not deniable (rooms draft, "Application
    /// protection"). Every member's device keys must be known from its
    /// verified roster (first contact records them).
    pub fn create_room_signed(
        &mut self,
        members: &[pamp::AccountId],
        ds_url: &str,
        transport: &dyn Transport,
    ) -> Result<[u8; 32]> {
        self.create_room_full(members, ds_url, transport, SIGNED, COLLECTIVE)
    }

    /// The signature keys a member is known by: this device's own for
    /// this account, otherwise the session's verified roster keys.
    fn signers_of(&self, account: &[u8]) -> Result<Vec<Vec<u8>>> {
        if account == self.account_id()?.as_slice() {
            return Ok(vec![self.identity.device_sig_public()?.to_bytes()]);
        }
        let signers = self
            .peer_signers
            .get(&hex::encode(account))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                Error::NotFound(
                    "room: that member's device keys are not verified yet (first contact records them)"
                        .into(),
                )
            })?;
        signers
            .iter()
            .map(|h| hex::decode(h).map_err(|e| err(e.to_string())))
            .collect()
    }

    /// Creates a room with an explicit DS candidate list (rooms draft,
    /// "Delivery-service takeover"): `ds_urls[0]` serves the room and the
    /// rest, in order, take over if it fails. `profile` is [`MAC_ONLY`] or
    /// [`SIGNED`]; `auth_mode` is [`COLLECTIVE`] or [`BOUNDED`] (MAC-only
    /// rooms only).
    pub fn create_room_with_candidates(
        &mut self,
        members: &[pamp::AccountId],
        ds_urls: &[&str],
        transport: &dyn Transport,
        profile: u64,
        auth_mode: u64,
    ) -> Result<[u8; 32]> {
        if ds_urls.is_empty() {
            return Err(err("room: at least one DS"));
        }
        if profile != SIGNED && profile != MAC_ONLY {
            return Err(err("room: unknown profile"));
        }
        if auth_mode != COLLECTIVE && auth_mode != BOUNDED {
            return Err(err("room: unknown authenticity mode"));
        }
        let mut candidates = Vec::new();
        for u in ds_urls {
            let u = u.trim_end_matches('/').to_string();
            let k = HttpTransport::new(u.clone()).home_key()?;
            candidates.push((u, k));
        }
        self.create_room_inner(members, candidates, transport, profile, auth_mode)
    }

    fn create_room_full(
        &mut self,
        members: &[pamp::AccountId],
        ds_url: &str,
        transport: &dyn Transport,
        profile: u64,
        auth_mode: u64,
    ) -> Result<[u8; 32]> {
        self.create_room_with_candidates(members, &[ds_url], transport, profile, auth_mode)
    }

    fn create_room_inner(
        &mut self,
        members: &[pamp::AccountId],
        candidates: Vec<(String, Vec<u8>)>,
        transport: &dyn Transport,
        profile: u64,
        auth_mode: u64,
    ) -> Result<[u8; 32]> {
        let (ds_url, ds_key) = candidates[0].clone();
        // One leaf per device: this device first, then this account's
        // other devices, then every device of each member (per-device
        // leaves, pinned for -01; a device self-updates without
        // stranding its siblings).
        let me_acct = self.account_id()?;
        let mut leaves: Vec<(pamp::AccountId, Option<crate::client::PeerDevice>)> =
            vec![(me_acct, None)];
        for d in self.peer_devices(&me_acct) {
            leaves.push((me_acct, Some(d)));
        }
        for m in members {
            let ds = self.peer_devices(m);
            if ds.is_empty() {
                return Err(Error::NotFound("room: no session with a member".into()));
            }
            for d in ds {
                leaves.push((*m, Some(d)));
            }
        }
        let my_device = self.identity.device_bytes()?;
        let mut signers = BTreeMap::new();
        let mut roster = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for (l, (acct, d)) in leaves.iter().enumerate() {
            let l = l as u64;
            roster.insert(l, acct.to_vec());
            devices.insert(l, d.map(|d| d.device).unwrap_or(my_device));
            if profile == SIGNED {
                signers.insert(l, self.signers_of(acct)?);
            }
        }
        let mut room_id = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut room_id);
        let n = leaves.len() as u64;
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
        let state = RoomState {
            room_id,
            tree,
            me,
            members: roster.clone(),
            ds_url: ds_url.clone(),
            ds_key: ds_key.clone(),
            candidates: candidates.clone(),
            ds_index: 0,
            roster_version,
            prev: None,
            left: false,
            auth_mode,
            own_key: None,
            peer_keys: BTreeMap::new(),
            profile,
            signers: signers.clone(),
            devices: devices.clone(),
        };
        state.ensure_mailboxes()?;
        self.put_room_state(&state)?;
        let item = LogItem {
            commit: out.commit.clone(),
            publics: out.path_publics.clone(),
            added: Vec::new(),
            removed: Vec::new(),
            sig: None,
        };
        for (l, (_, d)) in leaves.iter().enumerate().skip(1) {
            let d = d.expect("every leaf but this device's names a device");
            let welcome = welcome_value(&state, l as u64, &leaf_secrets[l], &before, &item, 0)?;
            let cap = self.peer_device_capability(&d)?;
            self.send_with_device(&d, CT_ROOM_WELCOME, &welcome, 0, transport, &cap)?;
        }
        let _ = (roster, signers, devices);
        Ok(room_id)
    }

    /// Joins every room whose welcome has arrived over a 1:1 session
    /// (content type 21, already received by `receive_from`): processes
    /// the commit that admits this member from the tree it was built on
    /// and stores the room. The welcome must come from the account of
    /// that commit's committer, and give this account a leaf the room's
    /// member list assigns to it. Returns the ids of the rooms joined.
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
            let item = LogItem::decode(r.req(5)?, None)?;
            let members = members_from(r.req(6)?)?;
            let ds_url = r.opt_text(7)?.unwrap_or_default().to_string();
            let ds_key = r.bytes(8)?.to_vec();
            let roster_version = r.uint(9)?;
            let epoch = r.opt_uint(10)?.unwrap_or(0);
            let auth_mode = r.opt_uint(11)?.unwrap_or(COLLECTIVE);
            let profile = r.opt_uint(12)?.unwrap_or(MAC_ONLY);
            let signers = match r.opt(13) {
                Some(v) => signers_from(v)?,
                None => BTreeMap::new(),
            };
            let candidates = match r.opt(14) {
                Some(v) => candidates_from(v)?,
                None => vec![(ds_url.clone(), ds_key.clone())],
            };
            let ds_index = r.opt_uint(15)?.unwrap_or(0);
            let devices = match r.opt(16) {
                Some(v) => devices_from(v)?,
                None => BTreeMap::new(),
            };
            r.finish()?;
            // The leaf is this device's, not only this account's.
            if !devices.is_empty() && devices.get(&leaf) != Some(&self.identity.device_bytes()?) {
                return Err(Error::Crypto(
                    "room welcome: the leaf it gives is another device's".into(),
                ));
            }
            if candidates.get(ds_index as usize) != Some(&(ds_url.clone(), ds_key.clone())) {
                return Err(Error::Crypto(
                    "room welcome: the DS is not the candidate it claims to be".into(),
                ));
            }
            // A signed room must list this device among this member's
            // signers, or nothing it sends would verify.
            if profile == SIGNED {
                let mine = self.identity.device_sig_public()?.to_bytes();
                if !signers.get(&leaf).is_some_and(|pks| pks.contains(&mine)) {
                    return Err(Error::Crypto(
                        "room welcome: this device is not among this member's signers".into(),
                    ));
                }
            }
            let committer = members.get(&item.commit.committer).map(hex::encode);
            if committer != Some(from.clone()) {
                return Err(Error::Crypto(
                    "room welcome: its sender is not the member who admitted this account".into(),
                ));
            }
            if members.get(&leaf).map(|a| a.as_slice()) != Some(self.account_id()?.as_slice()) {
                return Err(Error::Crypto(
                    "room welcome: the leaf it gives is not this account's".into(),
                ));
            }
            let mut me = MemberState::new(leaf, epoch, leaf_secret);
            pamp::groups::process_commit(&mut tree, &mut me, &item.commit, &item.publics)?;
            let state = RoomState {
                room_id,
                tree,
                me,
                members,
                ds_url,
                ds_key,
                candidates,
                ds_index,
                roster_version,
                prev: None,
                left: false,
                auth_mode,
                own_key: None,
                peer_keys: BTreeMap::new(),
                profile,
                signers,
                devices,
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
        if state.left {
            return Err(err("room: this account was removed"));
        }
        let content = pamp::Content {
            content_type: 1,
            payload: text.as_bytes().to_vec(),
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        };
        let me = self.account_id()?;
        let keys = state.keys()?;
        let home = state.home_id();
        let fan_out = |state: &RoomState, body: Vec<u8>| -> Result<()> {
            for leaf in state.members.keys() {
                if *leaf != state.me.leaf {
                    state.deposit(&leaf_box(&keys, &home, *leaf), body.clone())?;
                }
            }
            Ok(())
        };
        if state.profile == SIGNED {
            let sk = self.identity.device_sig_secret()?;
            return fan_out(&state, state.seal_message(&me, &content, None, Some(&sk))?);
        }
        if state.auth_mode != BOUNDED {
            return fan_out(&state, state.seal_message(&me, &content, None, None)?);
        }
        // Bounded mode: the first message of an epoch publishes a fresh
        // sending key, sealed under the collective protection (rooms
        // draft, "The MAC-only profile and its cost").
        let epoch = state.me.epoch;
        let mut state = state;
        let key = match state.own_key {
            Some((e, k)) if e == epoch => k,
            _ => {
                let mut k = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                let item = pamp::Content {
                    content_type: pamp::content::content_type::SENDER_EPOCH_KEY,
                    payload: pamp::SenderEpochKey { key: k, epoch }.encode()?,
                    ttl_seconds: 0,
                    thread_id: 0,
                    parent_id: 0,
                    parent_author: None,
                };
                fan_out(&state, state.seal_message(&me, &item, None, None)?)?;
                state.own_key = Some((epoch, k));
                self.put_room_state(&state)?;
                k
            }
        };
        fan_out(&state, state.seal_message(&me, &content, Some(&key), None)?)
    }

    /// Reads a room: messages in this member's mailbox of the previous
    /// and current epochs, then the commit log, advancing through every
    /// commit that authenticates (lowest sequence first) and reading
    /// each new epoch's mailbox in turn. A commit that removes this
    /// member ends its participation: the room is kept as history.
    pub fn room_receive(&mut self, room_id: &[u8; 32]) -> Result<Vec<RoomMessage>> {
        let mut state = self.room_state(room_id)?;
        if state.left {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        if let Some((tree, me)) = state.prev.clone() {
            let mut old = RoomState {
                tree,
                me,
                prev: None,
                ..state.clone()
            };
            // The previous epoch may have been at a DS that has since
            // failed; its leftovers are then lost, not fatal.
            if let Ok(msgs) = read_mailbox(&mut old) {
                out.extend(msgs);
            }
            state.peer_keys.extend(old.peer_keys);
        }
        loop {
            // The current DS first. If it fails, or holds no commit, the
            // next candidate's log for this epoch may hold a takeover
            // commit naming it (rooms draft, "Delivery-service takeover").
            let here = read_mailbox(&mut state).map(|m| out.extend(m));
            let local = if here.is_ok() {
                next_commit(&state)?
            } else {
                None
            };
            let item = match local {
                Some(item) => item,
                None => {
                    let next = state.ds_index + 1;
                    let taken = state
                        .at_candidate(next)
                        .and_then(|cand| next_commit(&cand).ok().flatten().map(|i| (cand, i)));
                    match taken {
                        Some((cand, item)) => {
                            state = cand;
                            item
                        }
                        None => {
                            here?;
                            break;
                        }
                    }
                }
            };
            if item.removed.contains(&state.me.leaf) {
                state.left = true;
                break;
            }
            let mut tree = state.tree.clone();
            let mut members = state.members.clone();
            let mut signers = state.signers.clone();
            let mut devices = state.devices.clone();
            item.apply(&mut tree, &mut members, &mut signers, &mut devices)?;
            let mut me = state.me.clone();
            pamp::groups::process_commit(&mut tree, &mut me, &item.commit, &item.publics)?;
            state.prev = Some((state.tree.clone(), state.me.clone()));
            state.tree = tree;
            state.me = me;
            state.members = members;
            state.signers = signers;
            state.devices = devices;
            state.roster_version = item.commit.roster_version;
            let floor = state.me.epoch.saturating_sub(1);
            state.peer_keys.retain(|(e, _), _| *e >= floor);
            state.ensure_mailboxes()?;
            self.put_room_state(&state)?;
        }
        self.put_room_state(&state)?;
        Ok(out)
    }

    /// A self-update (rooms draft, "Automatic self-update"): a fresh
    /// leaf secret and path, committed under the epoch MAC. Returns the
    /// room's epoch afterwards, through this commit or, when another
    /// member's commit was lower in the log, through that one.
    pub fn room_self_update(&mut self, room_id: &[u8; 32]) -> Result<u64> {
        self.room_commit(room_id, Vec::new(), Vec::new())?;
        self.room_epoch(room_id)
    }

    /// Adds `peer` (with an open 1:1 session) to a room: a fresh leaf
    /// for it, a commit that admits it, and its welcome over the 1:1
    /// session through `transport`. Returns the new member's leaf. Fails
    /// if another member's commit won the epoch first; the caller tries
    /// again from the new epoch.
    pub fn room_add_member(
        &mut self,
        room_id: &[u8; 32],
        peer: &pamp::AccountId,
        transport: &dyn Transport,
    ) -> Result<Vec<u64>> {
        self.room_receive(room_id)?;
        let state = self.room_state(room_id)?;
        if state
            .members
            .values()
            .any(|a| a.as_slice() == peer.as_slice())
        {
            return Err(err("room: that account is already a member"));
        }
        // A leaf for each of the account's devices this device has a
        // session with.
        let devices = self.peer_devices(peer);
        if devices.is_empty() {
            return Err(Error::NotFound("room: no session with that account".into()));
        }
        let signers = if state.profile == SIGNED {
            self.signers_of(peer)?
        } else {
            Vec::new()
        };
        let mut free = (0..).filter(|l| !state.members.contains_key(l));
        let mut added = Vec::new();
        let mut secrets = Vec::new();
        for d in &devices {
            let leaf = free.next().expect("a free leaf");
            let mut secret = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut secret);
            let (_, pk) = pamp::groups::derive_keypair(&secret)?;
            added.push(Added {
                leaf,
                account: peer.to_vec(),
                public: pk.to_bytes(),
                signers: signers.clone(),
                device: d.device,
            });
            secrets.push((leaf, secret, *d));
        }
        let Some((item, before)) = self.room_commit(room_id, added, Vec::new())? else {
            return Err(err("room: another commit won this epoch; add again"));
        };
        let after = self.room_state(room_id)?;
        let mut leaves = Vec::new();
        for (leaf, secret, d) in secrets {
            let welcome =
                welcome_value(&after, leaf, &secret, &before, &item, item.commit.epoch - 1)?;
            let cap = self.peer_device_capability(&d)?;
            self.send_with_device(&d, CT_ROOM_WELCOME, &welcome, 0, transport, &cap)?;
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    /// Removes a member by account id: its leaf and path are blanked and
    /// the commit's new path is wrapped to everyone else, so the removed
    /// member cannot read the next epoch (ROOM-1). It keeps what it
    /// could read before. Fails if another commit won the epoch first.
    pub fn room_remove_member(&mut self, room_id: &[u8; 32], account: &[u8]) -> Result<()> {
        self.room_receive(room_id)?;
        let state = self.room_state(room_id)?;
        // Every leaf of the account: all of its devices go.
        let leaves: Vec<u64> = state
            .members
            .iter()
            .filter(|(_, a)| a.as_slice() == account)
            .map(|(l, _)| *l)
            .collect();
        if leaves.is_empty() {
            return Err(Error::NotFound("room: that account is not a member".into()));
        }
        if leaves.contains(&state.me.leaf) {
            return Err(err(
                "room: a member does not remove itself by commit; it leaves",
            ));
        }
        match self.room_commit(room_id, Vec::new(), leaves)? {
            Some(_) => Ok(()),
            None => Err(err("room: another commit won this epoch; remove again")),
        }
    }

    /// Removes one device's leaf from a room (its account's other
    /// devices stay): used when the device leaves its account.
    pub fn room_remove_device(&mut self, room_id: &[u8; 32], device: &[u8; 16]) -> Result<()> {
        self.room_receive(room_id)?;
        let state = self.room_state(room_id)?;
        let leaves: Vec<u64> = state
            .devices
            .iter()
            .filter(|(_, d)| *d == device)
            .map(|(l, _)| *l)
            .collect();
        if leaves.is_empty() {
            return Ok(());
        }
        match self.room_commit(room_id, Vec::new(), leaves)? {
            Some(_) => Ok(()),
            None => Err(err("room: another commit won this epoch; remove again")),
        }
    }

    /// Commits the current epoch with roster changes, posts it to the
    /// commit log, and adopts it if it is the lowest valid entry. Returns
    /// the item and the tree it was built on when it won, `None` when
    /// another commit did (the room then advances through that one).
    fn room_commit(
        &mut self,
        room_id: &[u8; 32],
        added: Vec<Added>,
        removed: Vec<u64>,
    ) -> Result<Option<(LogItem, EpochTree)>> {
        self.room_receive(room_id)?;
        let state = self.room_state(room_id)?;
        self.room_commit_at(state, added, removed, None)
    }

    /// Moves the room to the next DS candidate (rooms draft,
    /// "Delivery-service takeover"): a commit naming the candidate's
    /// index, posted to the candidate's log for this epoch, where the
    /// other members look when the serving DS fails. Use it when the
    /// serving DS is unreachable or refused. Returns the new DS URL.
    pub fn room_takeover(&mut self, room_id: &[u8; 32]) -> Result<String> {
        // Catch up as far as the failed DS allows (a takeover by someone
        // else may already be waiting at the candidate).
        let _ = self.room_receive(room_id);
        let state = self.room_state(room_id)?;
        let next = state.ds_index + 1;
        let cand = state
            .at_candidate(next)
            .ok_or_else(|| err("room: no further DS candidate"))?;
        cand.ensure_mailboxes()?;
        match self.room_commit_at(cand, Vec::new(), Vec::new(), Some(next))? {
            Some(_) => {}
            None => {
                // Someone else's takeover won; we followed it.
            }
        }
        Ok(self.room_state(room_id)?.ds_url)
    }

    fn room_commit_at(
        &mut self,
        state: RoomState,
        added: Vec<Added>,
        removed: Vec<u64>,
        takeover: Option<u64>,
    ) -> Result<Option<(LogItem, EpochTree)>> {
        let room_id = state.room_id;
        let room_id = &room_id;
        if state.left {
            return Err(err("room: this account was removed"));
        }
        let keys = state.keys()?;
        let home = state.home_id();
        let mut tree = state.tree.clone();
        let mut members = state.members.clone();
        let mut signers = state.signers.clone();
        let mut devices = state.devices.clone();
        let mut item = LogItem {
            commit: TreeCommit {
                epoch: 0,
                committer: state.me.leaf,
                roster_version: 0,
                root_binding: [0u8; 64],
                wraps: Vec::new(),
                auth: Vec::new(),
                sequence: 0,
                ds_takeover: None,
            },
            publics: PathPublics::new(),
            added,
            removed,
            sig: None,
        };
        item.apply(&mut tree, &mut members, &mut signers, &mut devices)?;
        let before = tree.clone();
        let mut me = state.me.clone();
        let mut fresh = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut fresh);
        let roster_version = if item.added.is_empty() && item.removed.is_empty() {
            state.roster_version
        } else {
            state.roster_version + 1
        };
        let mut out = pamp::groups::commit(&mut tree, &mut me, fresh, roster_version, 0)?;
        out.commit.ds_takeover = takeover;
        // The groups draft's authentication profiles: a composite
        // signature in signed rooms, the epoch MAC in MAC-only rooms.
        if state.profile == SIGNED {
            out.commit.sign(&self.identity.device_sig_secret()?)?;
        } else {
            out.commit.mac_with(&keys.room_mac)?;
        }
        item.commit = out.commit;
        item.publics = out.path_publics;
        if state.profile == SIGNED {
            item.sig = Some(pamp::crypto::device_sign(
                &self.identity.device_sig_secret()?,
                &item.signed_input()?,
            ));
        }
        let body = item.encode(&keys.room_mac)?;
        let seq = state.deposit(&log_box(&keys, &home), body.clone())?;
        // The DS signed a receipt for this commit at `seq`; a log that
        // shows another commit there is equivocation evidence (rooms
        // draft, "Consistency": a member that holds both MUST refuse the
        // DS loudly and start the takeover procedure).
        if !log_agrees(&state, seq, &body)? {
            self.notices.push(format!(
                "room {}: the DS equivocated (its signed receipt and its log disagree); refused, taking over",
                hex::encode(&room_id[..8])
            ));
            if takeover.is_none() {
                let _ = self.room_takeover(room_id);
            }
            return Err(err(
                "room: the DS equivocated (its receipt and its log disagree); takeover started",
            ));
        }
        let winner = next_commit(&state)?;
        let mine = winner
            .as_ref()
            .is_some_and(|w| w.commit.root_binding == item.commit.root_binding);
        if !mine {
            self.room_receive(room_id)?;
            return Ok(None);
        }
        let next = RoomState {
            prev: Some((state.tree.clone(), state.me.clone())),
            tree,
            me,
            members,
            signers,
            devices,
            roster_version,
            ..state
        };
        next.ensure_mailboxes()?;
        self.put_room_state(&next)?;
        Ok(Some((item, before)))
    }
}

/// Fetches, opens and acknowledges this member's mailbox of `state`'s
/// epoch. Envelopes that do not authenticate are acknowledged and
/// dropped. In bounded mode a sender-epoch-key item (type 18) is
/// checked under the collective key and recorded, the first one per
/// sender per epoch only (the Tamarin model's `once_sender_key`), and
/// every other message must carry its sender's bounded tag.
fn read_mailbox(state: &mut RoomState) -> Result<Vec<RoomMessage>> {
    let keys = state.keys()?;
    let epoch = state.me.epoch;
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
        ds.ack(&b.token, &b.read, f.seq)?;
        let Some(o) = open_message(&keys, epoch, &f.envelope.body) else {
            continue;
        };
        let collective_ok = ct_eq(&app_tag(&keys, epoch, &o.nonce, &o.ct), &o.tag);
        // The sender's leaf, which must belong to the account the
        // plaintext names; without field 3, the account's first leaf.
        let sender_leaf = match o.leaf {
            Some(l) if state.members.get(&l) == Some(&o.msg.sender) => Some(l),
            Some(_) => continue,
            None => state
                .members
                .iter()
                .find(|(_, a)| **a == o.msg.sender)
                .map(|(l, _)| *l),
        };
        let Some(sender_leaf) = sender_leaf else {
            continue;
        };
        let leaf_key = sender_leaf.to_be_bytes().to_vec();
        if state.profile == SIGNED {
            // The sender's leaf, by the account the plaintext names, and a
            // signature under one of that leaf's device keys.
            let signed = o.sig.as_ref().is_some_and(|sig| {
                state.signers.get(&sender_leaf).is_some_and(|pks| {
                    signed_by_any(pks, &signed_input(epoch, &o.nonce, &o.ct), sig)
                })
            });
            if collective_ok && signed {
                out.push(o.msg);
            }
            continue;
        }
        if state.auth_mode != BOUNDED {
            if collective_ok {
                out.push(o.msg);
            }
            continue;
        }
        if o.msg.content.content_type == pamp::content::content_type::SENDER_EPOCH_KEY {
            if !collective_ok {
                continue;
            }
            if let Ok(k) = pamp::SenderEpochKey::decode(&o.msg.content.payload) {
                if k.epoch == epoch {
                    state
                        .peer_keys
                        .entry((epoch, leaf_key.clone()))
                        .or_insert(k.key);
                }
            }
            continue;
        }
        let Some(key) = state.peer_keys.get(&(epoch, leaf_key)) else {
            continue;
        };
        if ct_eq(&bounded_tag(key, epoch, &o.nonce, &o.ct), &o.tag) {
            out.push(o.msg);
        }
    }
    Ok(out)
}

/// The commit that leaves `state`'s epoch: the lowest-sequence entry of
/// the epoch's commit log that parses, authenticates under the epoch
/// MAC (the item tag and the commit's own) and names the next epoch.
/// Entries are not acknowledged.
/// Whether the DS's commit log holds `body` at `seq`, as its receipt
/// says. An entry missing there is not evidence (retention may have
/// cleared it); a different entry is.
fn log_agrees(state: &RoomState, seq: u64, body: &[u8]) -> Result<bool> {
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
    Ok(resp
        .envelopes
        .iter()
        .find(|f| f.seq == seq)
        .is_none_or(|f| f.envelope.body == body))
}

fn next_commit(state: &RoomState) -> Result<Option<LogItem>> {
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
        let Ok(item) = LogItem::decode(&v, Some(&keys.room_mac)) else {
            continue;
        };
        if item.commit.epoch != state.me.epoch + 1 {
            continue;
        }
        // At the serving DS a commit names no takeover; at a candidate it
        // must name exactly that candidate, the next one on the signed
        // list (rooms draft, "Candidate list").
        let expected = (state.ds_index > 0).then_some(state.ds_index);
        if item.commit.ds_takeover.is_some() && item.commit.ds_takeover != expected {
            continue;
        }
        let authentic = if state.profile == SIGNED {
            let pks = state
                .signers
                .get(&item.commit.committer)
                .cloned()
                .unwrap_or_default();
            let commit_ok = pks.iter().any(|pk| {
                pamp::crypto::DeviceSigPublicKey::from_bytes(pk)
                    .and_then(|k| item.commit.verify_signature(&k))
                    .is_ok()
            });
            let item_ok = item
                .signed_input()
                .ok()
                .zip(item.sig.as_ref())
                .is_some_and(|(m, sig)| signed_by_any(&pks, &m, sig));
            commit_ok && item_ok
        } else {
            item.commit.verify_mac(&keys.room_mac).is_ok()
        };
        if authentic {
            return Ok(Some(item));
        }
    }
    Ok(None)
}
