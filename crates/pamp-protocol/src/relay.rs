//! Relay operation CBOR types (cddl/relay.cddl, cddl/envelope.cddl).

use crate::cbor::{Value, decode, encode};
use crate::envelope::Envelope;
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryCapability(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositRequest {
    pub mailbox_token: [u8; 32],
    pub capability: [u8; 32],
    pub envelope: Envelope,
}

impl DepositRequest {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Bytes(self.capability.to_vec())),
            (Value::Uint(3), self.envelope.to_value()),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        let cap = as_bytes(get(m, 2)?)?;
        if mt.len() != 32 || cap.len() != 32 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        let mut capability = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        capability.copy_from_slice(cap);
        Ok(DepositRequest {
            mailbox_token,
            capability,
            envelope: Envelope::from_value(get(m, 3)?)?,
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
pub struct FetchRequest {
    pub mailbox_token: [u8; 32],
    pub from_counter: u64,
}

impl FetchRequest {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.from_counter)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        if mt.len() != 32 {
            return Err(Error::new("mailbox token size"));
        }
        let mut mailbox_token = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        Ok(FetchRequest {
            mailbox_token,
            from_counter: as_uint(get(m, 2)?)?,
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
pub struct Ack {
    pub mailbox_token: [u8; 32],
    pub envelope_nonce: [u8; 16],
    pub counter: u64,
    pub sig: Vec<u8>,
}

impl Ack {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Bytes(self.envelope_nonce.to_vec())),
            (Value::Uint(3), Value::Uint(self.counter)),
            (Value::Uint(4), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        let en = as_bytes(get(m, 2)?)?;
        if mt.len() != 32 || en.len() != 16 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        let mut envelope_nonce = [0u8; 16];
        mailbox_token.copy_from_slice(mt);
        envelope_nonce.copy_from_slice(en);
        Ok(Ack {
            mailbox_token,
            envelope_nonce,
            counter: as_uint(get(m, 3)?)?,
            sig: as_bytes(get(m, 4)?)?.to_vec(),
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
pub struct FailureReport {
    pub mailbox_token: [u8; 32],
    pub envelope_nonce: [u8; 16],
    pub reason: u64,
    pub sig: Vec<u8>,
}

impl FailureReport {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Bytes(self.envelope_nonce.to_vec())),
            (Value::Uint(3), Value::Uint(self.reason)),
            (Value::Uint(4), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        let en = as_bytes(get(m, 2)?)?;
        if mt.len() != 32 || en.len() != 16 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        let mut envelope_nonce = [0u8; 16];
        mailbox_token.copy_from_slice(mt);
        envelope_nonce.copy_from_slice(en);
        Ok(FailureReport {
            mailbox_token,
            envelope_nonce,
            reason: as_uint(get(m, 3)?)?,
            sig: as_bytes(get(m, 4)?)?.to_vec(),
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
pub struct RelayError {
    pub code: u64,
    pub title: String,
    pub detail: String,
}

impl RelayError {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.code)),
            (Value::Uint(2), Value::Text(self.title.clone())),
            (Value::Uint(3), Value::Text(self.detail.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(RelayError {
            code: as_uint(get(m, 1)?)?,
            title: as_text(get(m, 2)?)?.to_string(),
            detail: as_text(get(m, 3)?)?.to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerCapabilities {
    pub max_frame: u64,
    pub resume: bool,
    pub push: bool,
    pub rekey_cadence: u64,
    pub shaping_budget: u64,
}

impl BearerCapabilities {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.max_frame)),
            (Value::Uint(2), Value::Uint(if self.resume { 1 } else { 0 })),
            (Value::Uint(3), Value::Uint(if self.push { 1 } else { 0 })),
            (Value::Uint(4), Value::Uint(self.rekey_cadence)),
            (Value::Uint(5), Value::Uint(self.shaping_budget)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(BearerCapabilities {
            max_frame: as_uint(get(m, 1)?)?,
            resume: as_uint(get(m, 2)?)? != 0,
            push: as_uint(get(m, 3)?)? != 0,
            rekey_cadence: as_uint(get(m, 4)?)?,
            shaping_budget: as_uint(get(m, 5)?)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_request_roundtrip() {
        let d = DepositRequest {
            mailbox_token: [0x11; 32],
            capability: [0x22; 32],
            envelope: Envelope {
                mailbox_token: [0x33; 32],
                size_class: 2,
                time_class: 1,
                body: vec![0xaa],
            },
        };
        let b = d.encode().unwrap();
        assert_eq!(d, DepositRequest::decode(&b).unwrap());
        std::fs::write("/tmp/deposit_request_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn fetch_request_roundtrip() {
        let f = FetchRequest {
            mailbox_token: [0x44; 32],
            from_counter: 5,
        };
        let b = f.encode().unwrap();
        assert_eq!(f, FetchRequest::decode(&b).unwrap());
        std::fs::write("/tmp/fetch_request_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn ack_roundtrip() {
        let a = Ack {
            mailbox_token: [0x55; 32],
            envelope_nonce: [0x66; 16],
            counter: 9,
            sig: vec![0x77; 64],
        };
        let b = a.encode().unwrap();
        assert_eq!(a, Ack::decode(&b).unwrap());
        std::fs::write("/tmp/ack_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn failure_report_roundtrip() {
        let fr = FailureReport {
            mailbox_token: [0x88; 32],
            envelope_nonce: [0x99; 16],
            reason: 1,
            sig: vec![0xaa; 64],
        };
        let b = fr.encode().unwrap();
        assert_eq!(fr, FailureReport::decode(&b).unwrap());
        std::fs::write("/tmp/failure_report_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn bearer_capabilities_roundtrip() {
        let bc = BearerCapabilities {
            max_frame: 182,
            resume: true,
            push: false,
            rekey_cadence: 8,
            shaping_budget: 1,
        };
        let v = bc.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = BearerCapabilities::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(bc, d);
        std::fs::write("/tmp/bearer_capabilities_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn relay_error_roundtrip() {
        let re = RelayError {
            code: 2,
            title: "unavailable".into(),
            detail: "mailbox full".into(),
        };
        let v = re.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = RelayError::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(re, d);
        std::fs::write("/tmp/relay_error_hex.txt", hex_full(&b)).unwrap();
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
