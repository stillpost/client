//! Rooms and channels CBOR types (cddl/rooms.cddl).

use crate::cbor::{Value, decode, encode};
use crate::content::Content;
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomCreate {
    pub room_id: [u8; 32],
    pub mode: u64,    // 1 private, 2 channel
    pub profile: u64, // 1 signed, 2 mac-only
    pub members: Vec<[u8; 16]>,
    pub owner_sig: Vec<u8>, // hybrid-sig 4741
}

impl RoomCreate {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.mode)),
            (Value::Uint(3), Value::Uint(self.profile)),
            (
                Value::Uint(4),
                Value::Array(
                    self.members
                        .iter()
                        .map(|d| Value::Bytes(d.to_vec()))
                        .collect(),
                ),
            ),
            (Value::Uint(5), Value::Bytes(self.owner_sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let rid = as_bytes(get(m, 1)?)?;
        if rid.len() != 32 {
            return Err(Error::new("room id size"));
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(rid);
        let arr = as_array(get(m, 4)?)?;
        let mut members = Vec::new();
        for d in arr {
            let b = as_bytes(d)?;
            if b.len() != 16 {
                return Err(Error::new("device id size"));
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            members.push(a);
        }
        Ok(RoomCreate {
            room_id,
            mode: as_uint(get(m, 2)?)?,
            profile: as_uint(get(m, 3)?)?,
            members,
            owner_sig: as_bytes(get(m, 5)?)?.to_vec(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomCommit {
    pub room_id: [u8; 32],
    pub epoch: u64,
    pub sequence: u64,
    pub commit_blob: Vec<u8>,
    pub proposer_sig: Vec<u8>,
}

impl RoomCommit {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.epoch)),
            (Value::Uint(3), Value::Uint(self.sequence)),
            (Value::Uint(4), Value::Bytes(self.commit_blob.clone())),
            (Value::Uint(5), Value::Bytes(self.proposer_sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let rid = as_bytes(get(m, 1)?)?;
        if rid.len() != 32 {
            return Err(Error::new("room id size"));
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(rid);
        Ok(RoomCommit {
            room_id,
            epoch: as_uint(get(m, 2)?)?,
            sequence: as_uint(get(m, 3)?)?,
            commit_blob: as_bytes(get(m, 4)?)?.to_vec(),
            proposer_sig: as_bytes(get(m, 5)?)?.to_vec(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub device_id: [u8; 16],
    pub seniority: u64,
    pub sig: Vec<u8>,
}

impl Candidate {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.seniority)),
            (Value::Uint(3), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let d = as_bytes(get(m, 1)?)?;
        if d.len() != 16 {
            return Err(Error::new("device id size"));
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(d);
        Ok(Candidate {
            device_id,
            seniority: as_uint(get(m, 2)?)?,
            sig: as_bytes(get(m, 3)?)?.to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsTakeover {
    pub room_id: [u8; 32],
    pub candidates: Vec<Candidate>,
    pub epoch: u64,
}

impl DsTakeover {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (
                Value::Uint(2),
                Value::Array(self.candidates.iter().map(|c| c.to_value()).collect()),
            ),
            (Value::Uint(3), Value::Uint(self.epoch)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let rid = as_bytes(get(m, 1)?)?;
        if rid.len() != 32 {
            return Err(Error::new("room id size"));
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(rid);
        let arr = as_array(get(m, 2)?)?;
        let mut candidates = Vec::new();
        for c in arr {
            candidates.push(Candidate::from_value(c)?);
        }
        Ok(DsTakeover {
            room_id,
            candidates,
            epoch: as_uint(get(m, 3)?)?,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelPost {
    pub room_id: [u8; 32],
    pub post_id: u64,
    pub content: Content,
    pub author_sig: Vec<u8>,
    pub posted_at: u64,
}

impl ChannelPost {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.post_id)),
            (Value::Uint(3), self.content.to_value()),
            (Value::Uint(4), Value::Bytes(self.author_sig.clone())),
            (Value::Uint(5), Value::Uint(self.posted_at)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let rid = as_bytes(get(m, 1)?)?;
        if rid.len() != 32 {
            return Err(Error::new("room id size"));
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(rid);
        Ok(ChannelPost {
            room_id,
            post_id: as_uint(get(m, 2)?)?,
            content: Content::from_value(get(m, 3)?)?,
            author_sig: as_bytes(get(m, 4)?)?.to_vec(),
            posted_at: as_uint(get(m, 5)?)?,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

// helpers
fn get(m: &[(Value, Value)], k: u64) -> Result<&Value> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .map(|(_, vv)| vv)
        .ok_or_else(|| Error::new(format!("missing field {}", k)))
}
fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(Error::new("expected map")),
    }
}
fn as_uint(v: &Value) -> Result<u64> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => Err(Error::new("expected uint")),
    }
}
fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::new("expected bytes")),
    }
}
fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::new("expected array")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_post_roundtrip() {
        let cp = ChannelPost {
            room_id: [0x11; 32],
            post_id: 42,
            content: Content {
                content_type: 1,
                payload: b"hello".to_vec(),
                ttl_seconds: 0,
                thread_id: 0,
                parent_id: 0,
            },
            author_sig: vec![0x99; 64],
            posted_at: 1700000000,
        };
        let b = cp.encode().unwrap();
        assert_eq!(cp, ChannelPost::decode(&b).unwrap());
        std::fs::write("/tmp/channel_post_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn room_create_roundtrip() {
        let rc = RoomCreate {
            room_id: [0x22; 32],
            mode: 1,
            profile: 2,
            members: vec![[0x33; 16], [0x44; 16]],
            owner_sig: vec![0x55; 64],
        };
        let b = rc.encode().unwrap();
        assert_eq!(rc, RoomCreate::decode(&b).unwrap());
    }
}

fn hex_full(b: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(LUT[(x >> 4) as usize] as char);
        s.push(LUT[(x & 0x0f) as usize] as char);
    }
    s
}
