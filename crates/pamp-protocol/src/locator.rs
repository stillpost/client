//! Locator record CBOR types (cddl/locator.cddl).

use crate::HybridKemPk;
use crate::IntroKey;
use crate::OneTimeKem;
use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeEntry {
    pub url: String,
    pub home_pk: Vec<u8>,
    pub bearer_profile: u64,
}

impl HomeEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.url.clone())),
            (Value::Uint(2), Value::Bytes(self.home_pk.clone())),
            (Value::Uint(3), Value::Uint(self.bearer_profile)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(HomeEntry {
            url: as_text(get(m, 1)?)?.to_string(),
            home_pk: as_bytes(get(m, 2)?)?.to_vec(),
            bearer_profile: as_uint(get(m, 3)?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtProof {
    pub tree_size: u64,
    pub inclusion: Vec<u8>,
    pub consistency: Vec<u8>,
    pub vrf_output: Vec<u8>,
    pub witness_sigs: Vec<Vec<u8>>,
}

impl KtProof {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.tree_size)),
            (Value::Uint(2), Value::Bytes(self.inclusion.clone())),
            (Value::Uint(3), Value::Bytes(self.consistency.clone())),
            (Value::Uint(4), Value::Bytes(self.vrf_output.clone())),
            (
                Value::Uint(5),
                Value::Array(
                    self.witness_sigs
                        .iter()
                        .map(|b| Value::Bytes(b.clone()))
                        .collect(),
                ),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let arr = as_array(get(m, 5)?)?;
        let mut sigs = Vec::new();
        for x in arr {
            sigs.push(as_bytes(x)?.to_vec());
        }
        Ok(KtProof {
            tree_size: as_uint(get(m, 1)?)?,
            inclusion: as_bytes(get(m, 2)?)?.to_vec(),
            consistency: as_bytes(get(m, 3)?)?.to_vec(),
            vrf_output: as_bytes(get(m, 4)?)?.to_vec(),
            witness_sigs: sigs,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorRecord {
    pub account_id: [u8; 48],
    pub version: u64,
    pub devices: Vec<[u8; 16]>,
    pub homes: Vec<HomeEntry>,
    pub intro_key: IntroKey,
    pub contact_token: [u8; 32],
    pub issued_at: u64,
    pub root_sig: Vec<u8>,
    pub kt_proof: KtProof,
}

impl LocatorRecord {
    pub fn to_value(&self) -> Value {
        let devices = Value::Array(
            self.devices
                .iter()
                .map(|d| Value::Bytes(d.to_vec()))
                .collect(),
        );
        let homes = Value::Array(self.homes.iter().map(|h| h.to_value()).collect());
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.version)),
            (Value::Uint(3), devices),
            (Value::Uint(4), homes),
            (Value::Uint(5), self.intro_key.to_value()),
            (Value::Uint(6), Value::Bytes(self.contact_token.to_vec())),
            (Value::Uint(7), Value::Uint(self.issued_at)),
            (Value::Uint(8), Value::Bytes(self.root_sig.clone())),
            (Value::Uint(9), self.kt_proof.to_value()),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let dev_arr = as_array(get(m, 3)?)?;
        let mut devices = Vec::new();
        for d in dev_arr {
            let b = as_bytes(d)?;
            if b.len() != 16 {
                return Err(Error::new("device id size"));
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            devices.push(a);
        }
        let home_arr = as_array(get(m, 4)?)?;
        let mut homes = Vec::new();
        for h in home_arr {
            homes.push(HomeEntry::from_value(h)?);
        }
        let acct = as_bytes(get(m, 1)?)?;
        if acct.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut account_id = [0u8; 48];
        account_id.copy_from_slice(acct);
        let ct = as_bytes(get(m, 6)?)?;
        if ct.len() != 32 {
            return Err(Error::new("contact token size"));
        }
        let mut contact_token = [0u8; 32];
        contact_token.copy_from_slice(ct);
        Ok(LocatorRecord {
            account_id,
            version: as_uint(get(m, 2)?)?,
            devices,
            homes,
            intro_key: IntroKey::from_value(get(m, 5)?)?,
            contact_token,
            issued_at: as_uint(get(m, 7)?)?,
            root_sig: as_bytes(get(m, 8)?)?.to_vec(),
            kt_proof: KtProof::from_value(get(m, 9)?)?,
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

fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::new("expected array")),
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
    fn locator_roundtrip() {
        let lr = LocatorRecord {
            account_id: [0x11; 48],
            version: 7,
            devices: vec![[0x22; 16]],
            homes: vec![HomeEntry {
                url: "https://home.example".into(),
                home_pk: vec![0x33; 32],
                bearer_profile: 1,
            }],
            intro_key: IntroKey {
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
            },
            contact_token: [0x55; 32],
            issued_at: 1700000000,
            root_sig: vec![0x66; 100],
            kt_proof: KtProof {
                tree_size: 42,
                inclusion: vec![0x77; 16],
                consistency: vec![0x88; 16],
                vrf_output: vec![0x99; 32],
                witness_sigs: vec![vec![0xaa; 64], vec![0xbb; 64], vec![0xcc; 64]],
            },
        };
        let b = lr.encode().unwrap();
        let d = LocatorRecord::decode(&b).unwrap();
        assert_eq!(lr, d);
    }

    #[test]
    fn print_locator_vector() {
        let lr = LocatorRecord {
            account_id: [0x11; 48],
            version: 7,
            devices: vec![[0x22; 16]],
            homes: vec![HomeEntry {
                url: "https://home.example".into(),
                home_pk: vec![0x33; 32],
                bearer_profile: 1,
            }],
            intro_key: IntroKey {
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
            },
            contact_token: [0x55; 32],
            issued_at: 1700000000,
            root_sig: vec![0x66; 100],
            kt_proof: KtProof {
                tree_size: 42,
                inclusion: vec![0x77; 16],
                consistency: vec![0x88; 16],
                vrf_output: vec![0x99; 32],
                witness_sigs: vec![vec![0xaa; 64], vec![0xbb; 64], vec![0xcc; 64]],
            },
        };
        let b = lr.encode().unwrap();
        // print length and first 64 hex chars
        std::fs::write("/tmp/locator_hex.txt", hex_full(&b)).unwrap();
        println!("LOCATOR_LEN={}", b.len());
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
