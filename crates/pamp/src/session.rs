//! Session handshake CBOR types (cddl/session.cddl).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemCt {
    pub ct_x: [u8; 56],
    pub ct_ml: Vec<u8>, // 1568
}

impl HybridKemCt {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.ct_x.to_vec())),
            (Value::Uint(2), Value::Bytes(self.ct_ml.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let x = as_bytes(get(m, 1)?)?;
        if x.len() != 56 {
            return Err(Error::new("ct_x size"));
        }
        let mut ct_x = [0u8; 56];
        ct_x.copy_from_slice(x);
        Ok(HybridKemCt {
            ct_x,
            ct_ml: as_bytes(get(m, 2)?)?.to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemPk {
    pub pk_x: [u8; 56],
    pub pk_ml: Vec<u8>, // 1568
}

impl HybridKemPk {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.pk_x.to_vec())),
            (Value::Uint(2), Value::Bytes(self.pk_ml.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let x = as_bytes(get(m, 1)?)?;
        if x.len() != 56 {
            return Err(Error::new("pk_x size"));
        }
        let mut pk_x = [0u8; 56];
        pk_x.copy_from_slice(x);
        Ok(HybridKemPk {
            pk_x,
            pk_ml: as_bytes(get(m, 2)?)?.to_vec(),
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
pub struct SessionInit {
    pub account_id: [u8; 48],
    pub device_id: [u8; 16],
    pub hybrid_kem_ct: HybridKemCt,
    pub ratchet_pk: [u8; 32],
    pub psk_commit: [u8; 32],
    pub profile_id: u64,
}

impl SessionInit {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(3), self.hybrid_kem_ct.to_value()),
            (Value::Uint(4), Value::Bytes(self.ratchet_pk.to_vec())),
            (Value::Uint(5), Value::Bytes(self.psk_commit.to_vec())),
            (Value::Uint(6), Value::Uint(self.profile_id)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let acct = as_bytes(get(m, 1)?)?;
        if acct.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut account_id = [0u8; 48];
        account_id.copy_from_slice(acct);
        let dev = as_bytes(get(m, 2)?)?;
        if dev.len() != 16 {
            return Err(Error::new("device id size"));
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        let rpk = as_bytes(get(m, 4)?)?;
        if rpk.len() != 32 {
            return Err(Error::new("ratchet pk size"));
        }
        let mut ratchet_pk = [0u8; 32];
        ratchet_pk.copy_from_slice(rpk);
        let psk = as_bytes(get(m, 5)?)?;
        if psk.len() != 32 {
            return Err(Error::new("psk commit size"));
        }
        let mut psk_commit = [0u8; 32];
        psk_commit.copy_from_slice(psk);
        Ok(SessionInit {
            account_id,
            device_id,
            hybrid_kem_ct: HybridKemCt::from_value(get(m, 3)?)?,
            ratchet_pk,
            psk_commit,
            profile_id: as_uint(get(m, 6)?)?,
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
pub struct Rekey {
    pub new_ratchet_pk: [u8; 32],
    pub hybrid_kem_ct: HybridKemCt,
    pub round: u64,
}

impl Rekey {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.new_ratchet_pk.to_vec())),
            (Value::Uint(2), self.hybrid_kem_ct.to_value()),
            (Value::Uint(3), Value::Uint(self.round)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let nr = as_bytes(get(m, 1)?)?;
        if nr.len() != 32 {
            return Err(Error::new("new ratchet pk size"));
        }
        let mut new_ratchet_pk = [0u8; 32];
        new_ratchet_pk.copy_from_slice(nr);
        Ok(Rekey {
            new_ratchet_pk,
            hybrid_kem_ct: HybridKemCt::from_value(get(m, 2)?)?,
            round: as_uint(get(m, 3)?)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_init_roundtrip() {
        let si = SessionInit {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            hybrid_kem_ct: HybridKemCt {
                ct_x: [0x33; 56],
                ct_ml: vec![0x44; 1568],
            },
            ratchet_pk: [0x55; 32],
            psk_commit: [0x66; 32],
            profile_id: 1,
        };
        let b = si.encode().unwrap();
        assert_eq!(si, SessionInit::decode(&b).unwrap());
        std::fs::write("/tmp/session_init_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn rekey_roundtrip() {
        let r = Rekey {
            new_ratchet_pk: [0x77; 32],
            hybrid_kem_ct: HybridKemCt {
                ct_x: [0x88; 56],
                ct_ml: vec![0x99; 1568],
            },
            round: 3,
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Rekey::decode(&b).unwrap());
        std::fs::write("/tmp/rekey_hex.txt", hex_full(&b)).unwrap();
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
