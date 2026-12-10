//! Identity, roster, revocation and succession CBOR types (cddl/identity.cddl).

use crate::HybridKemPk;
use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub device_id: [u8; 16],
    pub sig_pk: Vec<u8>, // hybrid-sig-pk 2649
    pub kem_pk: HybridKemPk,
    pub lease_start: u64,
    pub lease_end: u64,
    pub role: u64,   // 1 primary, 2 secondary
    pub status: u64, // 1 active, 2 retired, 3 revoked
}

impl DeviceEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.sig_pk.clone())),
            (Value::Uint(3), self.kem_pk.to_value()),
            (Value::Uint(4), Value::Uint(self.lease_start)),
            (Value::Uint(5), Value::Uint(self.lease_end)),
            (Value::Uint(6), Value::Uint(self.role)),
            (Value::Uint(7), Value::Uint(self.status)),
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
        Ok(DeviceEntry {
            device_id,
            sig_pk: as_bytes(get(m, 2)?)?.to_vec(),
            kem_pk: HybridKemPk::from_value(get(m, 3)?)?,
            lease_start: as_uint(get(m, 4)?)?,
            lease_end: as_uint(get(m, 5)?)?,
            role: as_uint(get(m, 6)?)?,
            status: as_uint(get(m, 7)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub account_id: [u8; 48],
    pub version: u64,
    pub devices: Vec<DeviceEntry>,
    pub root_sig: Vec<u8>, // hybrid-sig
}

impl Roster {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.version)),
            (
                Value::Uint(3),
                Value::Array(self.devices.iter().map(|d| d.to_value()).collect()),
            ),
            (Value::Uint(4), Value::Bytes(self.root_sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let a = as_bytes(get(m, 1)?)?;
        if a.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut account_id = [0u8; 48];
        account_id.copy_from_slice(a);
        let arr = as_array(get(m, 3)?)?;
        let mut devices = Vec::new();
        for d in arr {
            devices.push(DeviceEntry::from_value(d)?);
        }
        Ok(Roster {
            account_id,
            version: as_uint(get(m, 2)?)?,
            devices,
            root_sig: as_bytes(get(m, 4)?)?.to_vec(),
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
pub struct OneTimeKem {
    pub key_id: u64,
    pub kem_pk: HybridKemPk,
}

impl OneTimeKem {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.key_id)),
            (Value::Uint(2), self.kem_pk.to_value()),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(OneTimeKem {
            key_id: as_uint(get(m, 1)?)?,
            kem_pk: HybridKemPk::from_value(get(m, 2)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroKey {
    pub intro_kem_pk: HybridKemPk,
    pub one_time: Vec<OneTimeKem>,
}

impl IntroKey {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.intro_kem_pk.to_value()),
            (
                Value::Uint(2),
                Value::Array(self.one_time.iter().map(|o| o.to_value()).collect()),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let arr = as_array(get(m, 2)?)?;
        let mut one_time = Vec::new();
        for o in arr {
            one_time.push(OneTimeKem::from_value(o)?);
        }
        Ok(IntroKey {
            intro_kem_pk: HybridKemPk::from_value(get(m, 1)?)?,
            one_time,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub account_id: [u8; 48],
    pub device_id: [u8; 16],
    pub flavour: u64, // 1 retired, 2 compromised
    pub roster_version: u64,
    pub sig: Vec<u8>,
    pub remote_wipe: bool,
}

impl Revocation {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(3), Value::Uint(self.flavour)),
            (Value::Uint(4), Value::Uint(self.roster_version)),
            (Value::Uint(5), Value::Bytes(self.sig.clone())),
            (
                Value::Uint(6),
                Value::Uint(if self.remote_wipe { 1 } else { 0 }),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let a = as_bytes(get(m, 1)?)?;
        if a.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut account_id = [0u8; 48];
        account_id.copy_from_slice(a);
        let d = as_bytes(get(m, 2)?)?;
        if d.len() != 16 {
            return Err(Error::new("device id size"));
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(d);
        Ok(Revocation {
            account_id,
            device_id,
            flavour: as_uint(get(m, 3)?)?,
            roster_version: as_uint(get(m, 4)?)?,
            sig: as_bytes(get(m, 5)?)?.to_vec(),
            remote_wipe: as_uint(get(m, 6)?)? != 0,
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
pub struct SuccessionStatement {
    pub old_account: [u8; 48],
    pub new_account: [u8; 48],
    pub sig: Vec<u8>,
    pub issued_at: u64,
}

impl SuccessionStatement {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.old_account.to_vec())),
            (Value::Uint(2), Value::Bytes(self.new_account.to_vec())),
            (Value::Uint(3), Value::Bytes(self.sig.clone())),
            (Value::Uint(4), Value::Uint(self.issued_at)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let o = as_bytes(get(m, 1)?)?;
        let n = as_bytes(get(m, 2)?)?;
        if o.len() != 48 || n.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut old_account = [0u8; 48];
        let mut new_account = [0u8; 48];
        old_account.copy_from_slice(o);
        new_account.copy_from_slice(n);
        Ok(SuccessionStatement {
            old_account,
            new_account,
            sig: as_bytes(get(m, 3)?)?.to_vec(),
            issued_at: as_uint(get(m, 4)?)?,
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
    fn roster_roundtrip() {
        let r = Roster {
            account_id: [0x11; 48],
            version: 3,
            devices: vec![DeviceEntry {
                device_id: [0x22; 16],
                sig_pk: vec![0x33; 64],
                kem_pk: HybridKemPk {
                    pk_x: [0x44; 56],
                    pk_ml: vec![0x44; 1568],
                },
                lease_start: 100,
                lease_end: 200,
                role: 1,
                status: 1,
            }],
            root_sig: vec![0x55; 64],
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Roster::decode(&b).unwrap());
        std::fs::write("/tmp/roster_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn revocation_roundtrip() {
        let r = Revocation {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            flavour: 2,
            roster_version: 4,
            sig: vec![0x33; 64],
            remote_wipe: true,
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Revocation::decode(&b).unwrap());
        std::fs::write("/tmp/revocation_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn succession_roundtrip() {
        let s = SuccessionStatement {
            old_account: [0x11; 48],
            new_account: [0x22; 48],
            sig: vec![0x33; 64],
            issued_at: 1700000000,
        };
        let b = s.encode().unwrap();
        assert_eq!(s, SuccessionStatement::decode(&b).unwrap());
        std::fs::write("/tmp/succession_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn intro_key_roundtrip() {
        let ik = IntroKey {
            intro_kem_pk: HybridKemPk {
                pk_x: [0x44; 56],
                pk_ml: vec![0x44; 1568],
            },
            one_time: vec![OneTimeKem {
                key_id: 7,
                kem_pk: HybridKemPk {
                    pk_x: [0x55; 56],
                    pk_ml: vec![0x55; 1568],
                },
            }],
        };
        let v = ik.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = IntroKey::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(ik, d);
        std::fs::write("/tmp/intro_key_hex.txt", hex_full(&b)).unwrap();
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
