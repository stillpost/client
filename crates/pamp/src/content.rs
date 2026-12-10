//! Content CBOR types (cddl/content.cddl).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub content_type: u64,
    pub payload: Vec<u8>,
    pub ttl_seconds: u64,
    pub thread_id: u64,
    pub parent_id: u64,
}

impl Content {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.content_type)),
            (Value::Uint(2), Value::Bytes(self.payload.clone())),
            (Value::Uint(3), Value::Uint(self.ttl_seconds)),
            (Value::Uint(4), Value::Uint(self.thread_id)),
            (Value::Uint(5), Value::Uint(self.parent_id)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(Content {
            content_type: as_uint(get(m, 1)?)?,
            payload: as_bytes(get(m, 2)?)?.to_vec(),
            ttl_seconds: as_uint(get(m, 3)?)?,
            thread_id: as_uint(get(m, 4)?)?,
            parent_id: as_uint(get(m, 5)?)?,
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
pub struct ChunkRef {
    pub hash: [u8; 32],
    pub size: u64,
    pub bearer_profile: u64,
}

impl ChunkRef {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.hash.to_vec())),
            (Value::Uint(2), Value::Uint(self.size)),
            (Value::Uint(3), Value::Uint(self.bearer_profile)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let h = as_bytes(get(m, 1)?)?;
        if h.len() != 32 {
            return Err(Error::new("chunk hash size"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(h);
        Ok(ChunkRef {
            hash,
            size: as_uint(get(m, 2)?)?,
            bearer_profile: as_uint(get(m, 3)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub mime: String,
    pub size: u64,
    pub content_key: [u8; 32],
    pub chunks: Vec<ChunkRef>,
}

impl Attachment {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.mime.clone())),
            (Value::Uint(2), Value::Uint(self.size)),
            (Value::Uint(3), Value::Bytes(self.content_key.to_vec())),
            (
                Value::Uint(4),
                Value::Array(self.chunks.iter().map(|c| c.to_value()).collect()),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let ck = as_bytes(get(m, 3)?)?;
        if ck.len() != 32 {
            return Err(Error::new("content key size"));
        }
        let mut content_key = [0u8; 32];
        content_key.copy_from_slice(ck);
        let arr = as_array(get(m, 4)?)?;
        let mut chunks = Vec::new();
        for c in arr {
            chunks.push(ChunkRef::from_value(c)?);
        }
        Ok(Attachment {
            mime: as_text(get(m, 1)?)?.to_string(),
            size: as_uint(get(m, 2)?)?,
            content_key,
            chunks,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    pub question: String,
    pub options: Vec<String>,
    pub anonymous: bool,
    pub closes_at: u64,
}

impl Poll {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.question.clone())),
            (
                Value::Uint(2),
                Value::Array(
                    self.options
                        .iter()
                        .map(|o| Value::Text(o.clone()))
                        .collect(),
                ),
            ),
            (
                Value::Uint(3),
                Value::Uint(if self.anonymous { 1 } else { 0 }),
            ),
            (Value::Uint(4), Value::Uint(self.closes_at)),
        ])
    }
    // Note: bool encoded as uint 0/1 per CDDL `bool`; Value has no Bool variant, so we use uint.
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let opts = as_array(get(m, 2)?)?;
        let mut options = Vec::new();
        for o in opts {
            options.push(as_text(o)?.to_string());
        }
        Ok(Poll {
            question: as_text(get(m, 1)?)?.to_string(),
            options,
            anonymous: as_uint(get(m, 3)?)? != 0,
            closes_at: as_uint(get(m, 4)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewOnce {
    pub wrapped_type: u64,
    pub wrapped_payload: Vec<u8>,
    pub view_count: u64,
}

impl ViewOnce {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.wrapped_type)),
            (Value::Uint(2), Value::Bytes(self.wrapped_payload.clone())),
            (Value::Uint(3), Value::Uint(self.view_count)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(ViewOnce {
            wrapped_type: as_uint(get(m, 1)?)?,
            wrapped_payload: as_bytes(get(m, 2)?)?.to_vec(),
            view_count: as_uint(get(m, 3)?)?,
        })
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
fn as_text(v: &Value) -> Result<&str> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(Error::new("expected text")),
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
    fn content_roundtrip() {
        let c = Content {
            content_type: 1,
            payload: vec![0xaa],
            ttl_seconds: 3600,
            thread_id: 0,
            parent_id: 0,
        };
        let b = c.encode().unwrap();
        assert_eq!(c, Content::decode(&b).unwrap());
        std::fs::write("/tmp/content_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn attachment_roundtrip() {
        let a = Attachment {
            mime: "image/png".into(),
            size: 1024,
            content_key: [0x11; 32],
            chunks: vec![ChunkRef {
                hash: [0x22; 32],
                size: 512,
                bearer_profile: 1,
            }],
        };
        let v = a.to_value();
        // wrap into a content payload by encoding attachment standalone
        let b = crate::cbor::encode(&v).unwrap();
        let d = Attachment::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(a, d);
        std::fs::write("/tmp/attachment_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn poll_roundtrip() {
        let p = Poll {
            question: "lunch?".into(),
            options: vec!["yes".into(), "no".into()],
            anonymous: true,
            closes_at: 0,
        };
        let b = crate::cbor::encode(&p.to_value()).unwrap();
        let d = Poll::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(p, d);
        std::fs::write("/tmp/poll_hex.txt", hex_full(&b)).unwrap();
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
