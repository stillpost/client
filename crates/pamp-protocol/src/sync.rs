//! Sync blob and backup container CBOR types (cddl/sync.cddl).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationEntry {
    pub conversation_id: [u8; 32],
    pub archived: bool,
    pub pinned: bool,
    pub last_read: u64,
}

impl ConversationEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.conversation_id.to_vec())),
            (
                Value::Uint(2),
                Value::Uint(if self.archived { 1 } else { 0 }),
            ),
            (Value::Uint(3), Value::Uint(if self.pinned { 1 } else { 0 })),
            (Value::Uint(4), Value::Uint(self.last_read)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(ConversationEntry {
            conversation_id: fixed_bytes::<32>(get(m, 1)?)?,
            archived: as_uint(get(m, 2)?)? != 0,
            pinned: as_uint(get(m, 3)?)? != 0,
            last_read: as_uint(get(m, 4)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadWatermark {
    pub conversation_id: [u8; 32],
    pub counter: u64,
    pub at: u64,
}

impl ReadWatermark {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.conversation_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.counter)),
            (Value::Uint(3), Value::Uint(self.at)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(ReadWatermark {
            conversation_id: fixed_bytes::<32>(get(m, 1)?)?,
            counter: as_uint(get(m, 2)?)?,
            at: as_uint(get(m, 3)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPayload {
    pub conversations: Vec<ConversationEntry>,
    pub watermarks: Vec<ReadWatermark>,
    pub settings: Vec<u8>,
}

impl SyncPayload {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (
                Value::Uint(1),
                Value::Array(self.conversations.iter().map(|c| c.to_value()).collect()),
            ),
            (
                Value::Uint(2),
                Value::Array(self.watermarks.iter().map(|w| w.to_value()).collect()),
            ),
            (Value::Uint(3), Value::Bytes(self.settings.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let ca = as_array(get(m, 1)?)?;
        let mut conversations = Vec::new();
        for c in ca {
            conversations.push(ConversationEntry::from_value(c)?);
        }
        let wa = as_array(get(m, 2)?)?;
        let mut watermarks = Vec::new();
        for w in wa {
            watermarks.push(ReadWatermark::from_value(w)?);
        }
        Ok(SyncPayload {
            conversations,
            watermarks,
            settings: as_bytes(get(m, 3)?)?.to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncBlob {
    pub version: u64,
    pub payload_ct: Vec<u8>,
    pub signature: Vec<u8>,
    pub counter: u64,
}

impl SyncBlob {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), Value::Bytes(self.payload_ct.clone())),
            (Value::Uint(3), Value::Bytes(self.signature.clone())),
            (Value::Uint(4), Value::Uint(self.counter)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(SyncBlob {
            version: as_uint(get(m, 1)?)?,
            payload_ct: as_bytes(get(m, 2)?)?.to_vec(),
            signature: as_bytes(get(m, 3)?)?.to_vec(),
            counter: as_uint(get(m, 4)?)?,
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
pub struct BackupContainer {
    pub version: u64,
    pub payload_ct: Vec<u8>,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
}

impl BackupContainer {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), Value::Bytes(self.payload_ct.clone())),
            (Value::Uint(3), Value::Bytes(self.salt.clone())),
            (Value::Uint(4), Value::Bytes(self.nonce.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(BackupContainer {
            version: as_uint(get(m, 1)?)?,
            payload_ct: as_bytes(get(m, 2)?)?.to_vec(),
            salt: as_bytes(get(m, 3)?)?.to_vec(),
            nonce: as_bytes(get(m, 4)?)?.to_vec(),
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
fn fixed_bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    let b = as_bytes(v)?;
    if b.len() != N {
        return Err(Error::new("fixed size mismatch"));
    }
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_blob_roundtrip() {
        let s = SyncBlob {
            version: 1,
            payload_ct: vec![0xaa; 16],
            signature: vec![0xbb; 64],
            counter: 5,
        };
        let b = s.encode().unwrap();
        assert_eq!(s, SyncBlob::decode(&b).unwrap());
        std::fs::write("/tmp/sync_blob_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn backup_container_roundtrip() {
        let bc = BackupContainer {
            version: 1,
            payload_ct: vec![0xcc; 32],
            salt: vec![0xdd; 16],
            nonce: vec![0xee; 12],
        };
        let b = bc.encode().unwrap();
        assert_eq!(bc, BackupContainer::decode(&b).unwrap());
        std::fs::write("/tmp/backup_container_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn sync_payload_roundtrip() {
        let sp = SyncPayload {
            conversations: vec![ConversationEntry {
                conversation_id: [0x11; 32],
                archived: false,
                pinned: true,
                last_read: 9,
            }],
            watermarks: vec![ReadWatermark {
                conversation_id: [0x22; 32],
                counter: 3,
                at: 1700000000,
            }],
            settings: vec![0x33; 4],
        };
        let v = sp.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = SyncPayload::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(sp, d);
        std::fs::write("/tmp/sync_payload_hex.txt", hex_full(&b)).unwrap();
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
