//! Envelope and envelope-file CBOR types (cddl/envelope.cddl).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

pub const ENVELOPE_VERSION: u64 = 1;

pub type MailboxToken = [u8; 32];
pub type EnvelopeNonce = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub mailbox_token: MailboxToken,
    pub size_class: u64,
    pub time_class: u64,
    pub body: Vec<u8>,
}

impl Envelope {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.size_class)),
            (Value::Uint(3), Value::Uint(self.time_class)),
            (Value::Uint(4), Value::Bytes(self.body.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(p) => p,
            _ => return Err(Error::new("envelope: not a map")),
        };
        let get = |k: u64| -> Result<&Value> {
            m.iter()
                .find(|(kk, _)| *kk == Value::Uint(k))
                .map(|(_, vv)| vv)
                .ok_or_else(|| Error::new(format!("envelope: missing field {}", k)))
        };
        let mt = get(1)?;
        let mailbox_token: MailboxToken = get_bytes::<32>(mt)?;
        let size_class = as_uint(get(2)?)?;
        let time_class = as_uint(get(3)?)?;
        let body = as_bytes(get(4)?)?.to_vec();
        Ok(Envelope {
            mailbox_token,
            size_class,
            time_class,
            body,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = decode(data)?;
        Self::from_value(&v)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeEntry {
    pub mailbox_token: MailboxToken,
    pub size_class: u64,
    pub time_class: u64,
    pub body: Vec<u8>,
    pub nonce: EnvelopeNonce,
}

impl EnvelopeEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.size_class)),
            (Value::Uint(3), Value::Uint(self.time_class)),
            (Value::Uint(4), Value::Bytes(self.body.clone())),
            (Value::Uint(5), Value::Bytes(self.nonce.to_vec())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(p) => p,
            _ => return Err(Error::new("entry: not a map")),
        };
        let get = |k: u64| -> Result<&Value> {
            m.iter()
                .find(|(kk, _)| *kk == Value::Uint(k))
                .map(|(_, vv)| vv)
                .ok_or_else(|| Error::new(format!("entry: missing field {}", k)))
        };
        let mailbox_token = get_bytes::<32>(get(1)?)?;
        let size_class = as_uint(get(2)?)?;
        let time_class = as_uint(get(3)?)?;
        let body = as_bytes(get(4)?)?.to_vec();
        let nonce = get_bytes::<16>(get(5)?)?;
        Ok(EnvelopeEntry {
            mailbox_token,
            size_class,
            time_class,
            body,
            nonce,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeFile {
    pub version: u64,
    pub entries: Vec<EnvelopeEntry>,
    pub file_mac: Vec<u8>, // 16 bytes
}

impl EnvelopeFile {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (
                Value::Uint(2),
                Value::Array(self.entries.iter().map(|e| e.to_value()).collect()),
            ),
            (Value::Uint(3), Value::Bytes(self.file_mac.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(p) => p,
            _ => return Err(Error::new("envelope-file: not a map")),
        };
        let get = |k: u64| -> Result<&Value> {
            m.iter()
                .find(|(kk, _)| *kk == Value::Uint(k))
                .map(|(_, vv)| vv)
                .ok_or_else(|| Error::new(format!("envelope-file: missing field {}", k)))
        };
        let version = as_uint(get(1)?)?;
        let arr = as_array(get(2)?)?;
        let mut entries = Vec::new();
        for e in arr {
            entries.push(EnvelopeEntry::from_value(e)?);
        }
        let file_mac = as_bytes(get(3)?)?.to_vec();
        Ok(EnvelopeFile {
            version,
            entries,
            file_mac,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = decode(data)?;
        Self::from_value(&v)
    }
}

// helpers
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
    fn envelope_roundtrip() {
        let e = Envelope {
            mailbox_token: [0x11; 32],
            size_class: 3,
            time_class: 2,
            body: vec![0xaa, 0xbb, 0xcc],
        };
        let b = e.encode().unwrap();
        let d = Envelope::decode(&b).unwrap();
        assert_eq!(e, d);
    }

    #[test]
    fn envelope_file_roundtrip() {
        let f = EnvelopeFile {
            version: 1,
            entries: vec![EnvelopeEntry {
                mailbox_token: [0x22; 32],
                size_class: 1,
                time_class: 0,
                body: vec![0xde, 0xad],
                nonce: [0x33; 16],
            }],
            file_mac: vec![0x44; 16],
        };
        let b = f.encode().unwrap();
        let d = EnvelopeFile::decode(&b).unwrap();
        assert_eq!(f, d);
    }

    #[test]
    fn print_envelope_vector() {
        let e = Envelope {
            mailbox_token: [0x11; 32],
            size_class: 3,
            time_class: 2,
            body: vec![0xaa, 0xbb, 0xcc],
        };
        let b = e.encode().unwrap();
        println!("ENVELOPE_HEX={}", hex(&b));
        let f = EnvelopeFile {
            version: 1,
            entries: vec![EnvelopeEntry {
                mailbox_token: [0x22; 32],
                size_class: 1,
                time_class: 0,
                body: vec![0xde, 0xad],
                nonce: [0x33; 16],
            }],
            file_mac: vec![0x44; 16],
        };
        let b2 = f.encode().unwrap();
        println!("ENVELOPE_FILE_HEX={}", hex(&b2));
    }
}

fn hex(b: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(LUT[(x >> 4) as usize] as char);
        s.push(LUT[(x & 0x0f) as usize] as char);
    }
    s
}

fn get_bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    match v {
        Value::Bytes(b) if b.len() == N => {
            let mut arr = [0u8; N];
            arr.copy_from_slice(b);
            Ok(arr)
        }
        _ => Err(Error::new("expected bytes of fixed size")),
    }
}
