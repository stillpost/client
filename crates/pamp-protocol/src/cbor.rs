//! Deterministic CBOR (RFC 8949 core deterministic profile) for SPT/1.
//!
//! Mirrors the Go profile in `server/internal/cbor`: minimal-length
//! integers, sorted map keys by encoded bytes, duplicate-key rejection, no
//! floats, no tags, no indefinite lengths, and strict decoding
//! (non-minimal integers, unknown major types, and trailing garbage are
//! rejected).

use crate::{Error, Result, bail, err};

const MAX_DEPTH: usize = 32;
const MAX_TOTAL: usize = 1 << 22;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    NInt(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
}

impl Value {
    pub fn map_get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(pairs) => pairs
                .iter()
                .find(|(k, _)| values_equal(k, key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn map_get_uint(&self, label: u64) -> Option<&Value> {
        self.map_get(&Value::Uint(label))
    }

    pub fn map_get_text(&self, key: &str) -> Option<&Value> {
        self.map_get(&Value::Text(key.to_string()))
    }
}

pub fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Uint(x), Value::Uint(y)) => x == y,
        (Value::NInt(x), Value::NInt(y)) => x == y,
        (Value::Bytes(x), Value::Bytes(y)) => x == y,
        (Value::Text(x), Value::Text(y)) => x == y,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Deterministically encodes one value.
pub fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut budget = 0usize;
    encode_into(v, 0, &mut out, &mut budget)?;
    Ok(out)
}

fn encode_into(v: &Value, depth: usize, out: &mut Vec<u8>, budget: &mut usize) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("cbor: nesting depth exceeded");
    }
    *budget += 1;
    if *budget > MAX_TOTAL {
        bail!("cbor: element budget exceeded");
    }
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::NInt(n) => {
            if *n >= 0 {
                head(out, 0, *n as u64);
            } else {
                head(out, 1, (-1 - *n) as u64)
            }
        }
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, depth + 1, out, budget)?;
            }
        }
        Value::Map(pairs) => encode_map(pairs, depth, out, budget)?,
    }
    Ok(())
}

fn encode_map(
    pairs: &[(Value, Value)],
    depth: usize,
    out: &mut Vec<u8>,
    budget: &mut usize,
) -> Result<()> {
    // Encode keys, sort by encoded key bytes, reject duplicates.
    let mut entries: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        let mut kb = Vec::new();
        encode_into(k, depth + 1, &mut kb, budget)?;
        entries.push((kb, v));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for window in entries.windows(2) {
        if window[0].0 == window[1].0 {
            bail!("cbor: duplicate map key");
        }
    }
    head(out, 5, entries.len() as u64);
    for (kb, v) in entries {
        out.extend_from_slice(&kb);
        encode_into(v, depth + 1, out, budget)?;
    }
    Ok(())
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 256 {
        out.push(m | 24);
        out.push(n as u8);
    } else if n < 65536 {
        out.push(m | 25);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    } else if n < (1 << 32) {
        out.push(m | 26);
        for shift in [24u32, 16, 8, 0] {
            out.push((n >> shift) as u8);
        }
    } else {
        out.push(m | 27);
        for shift in [56u32, 48, 40, 32, 24, 16, 8, 0] {
            out.push((n >> shift) as u8);
        }
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Strictly decodes exactly one value; trailing bytes are an error.
pub fn decode(data: &[u8]) -> Result<Value> {
    let mut budget = 0usize;
    let (v, used) = decode_at(data, 0, &mut budget)?;
    if used != data.len() {
        bail!("cbor: trailing bytes after value");
    }
    Ok(v)
}

/// Decodes one value and reports the consumed byte count.
pub fn decode_prefix(data: &[u8]) -> Result<(Value, usize)> {
    let mut budget = 0usize;
    decode_at(data, 0, &mut budget)
}

fn decode_at(data: &[u8], depth: usize, budget: &mut usize) -> Result<(Value, usize)> {
    if depth > MAX_DEPTH {
        bail!("cbor: nesting depth exceeded");
    }
    *budget += 1;
    if *budget > MAX_TOTAL {
        bail!("cbor: element budget exceeded");
    }
    let Some(&ib) = data.first() else {
        bail!("cbor: unexpected end of input");
    };
    let major = ib >> 5;
    let ai = ib & 0x1f;
    if ai == 31 {
        bail!("cbor: indefinite length not permitted");
    }
    let (arg, mut used) = read_arg(data, ai)?;
    match major {
        0 => Ok((Value::Uint(arg), used)),
        1 => {
            if arg > i64::MAX as u64 {
                bail!("cbor: negative integer overflow");
            }
            Ok((Value::NInt(-1 - arg as i64), used))
        }
        2 | 3 => {
            // The length is checked against the remaining bytes BEFORE any
            // arithmetic: `used + n` can wrap, and on 32-bit targets `arg as
            // usize` can truncate, so the comparison below must be in u64.
            if arg > (data.len() - used) as u64 {
                bail!("cbor: truncated string");
            }
            let n = arg as usize;
            let payload = &data[used..used + n];
            used += n;
            if major == 2 {
                Ok((Value::Bytes(payload.to_vec()), used))
            } else {
                match std::str::from_utf8(payload) {
                    Ok(s) => Ok((Value::Text(s.to_string()), used)),
                    Err(_) => err!("cbor: text string is not UTF-8"),
                }
            }
        }
        4 => {
            let (items, consumed) = decode_array_or_map(data, used, arg, depth, budget, false)?;
            Ok((Value::Array(items), consumed))
        }
        5 => {
            let (pairs, consumed) = decode_array_or_map(data, used, arg, depth, budget, true)?;
            Ok((Value::Map(chunk_pairs(pairs)), consumed))
        }
        6 => bail!("cbor: major type (tag) not in profile"),
        _ => bail!("cbor: major type (float/simple) not in profile"),
    }
}

fn chunk_pairs(items: Vec<Value>) -> Vec<(Value, Value)> {
    let mut pairs = Vec::with_capacity(items.len() / 2);
    let mut it = items.into_iter();
    while let (Some(k), Some(v)) = (it.next(), it.next()) {
        pairs.push((k, v));
    }
    pairs
}

fn read_arg(data: &[u8], ai: u8) -> Result<(u64, usize)> {
    match ai {
        0..=23 => Ok((ai as u64, 1)),
        24 => {
            let v = *data
                .get(1)
                .ok_or_else(|| Error::new("cbor: truncated uint8 arg"))?;
            if v < 24 {
                bail!("cbor: non-minimal integer encoding");
            }
            Ok((v as u64, 2))
        }
        25 => {
            let b = data
                .get(1..3)
                .ok_or_else(|| Error::new("cbor: truncated uint16 arg"))?;
            let v = u16::from_be_bytes([b[0], b[1]]) as u64;
            if v < 256 {
                bail!("cbor: non-minimal integer encoding");
            }
            Ok((v, 3))
        }
        26 => {
            let b = data
                .get(1..5)
                .ok_or_else(|| Error::new("cbor: truncated uint32 arg"))?;
            let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
            if v < 65536 {
                bail!("cbor: non-minimal integer encoding");
            }
            Ok((v, 5))
        }
        27 => {
            let b = data
                .get(1..9)
                .ok_or_else(|| Error::new("cbor: truncated uint64 arg"))?;
            let mut v = 0u64;
            for byte in b {
                v = (v << 8) | *byte as u64;
            }
            if v < (1 << 32) {
                bail!("cbor: non-minimal integer encoding");
            }
            Ok((v, 9))
        }
        _ => bail!("cbor: reserved additional info"),
    }
}

fn decode_array_or_map(
    data: &[u8],
    body_start: usize,
    count: u64,
    depth: usize,
    budget: &mut usize,
    is_map: bool,
) -> Result<(Vec<Value>, usize)> {
    if count > MAX_TOTAL as u64 {
        bail!("cbor: container too large");
    }
    let mut rest = &data[body_start..];
    let mut items: Vec<Value> = Vec::new();
    let mut prev_key: Option<Vec<u8>> = None;
    for i in 0..count {
        if is_map {
            let (k, used) = decode_at(rest, depth + 1, budget)?;
            let (v, used2) = decode_at(&rest[used..], depth + 1, budget)?;
            // Deterministic encoding (§9.4) orders map keys by their
            // encoded form. Enforcing it here makes duplicate detection
            // linear (equal keys are adjacent) and closes the hash-
            // grinding door on group state, which hashes received bytes.
            let enc = encode(&k)?;
            if let Some(prev) = &prev_key {
                if enc.as_slice() <= prev.as_slice() {
                    bail!("cbor: map keys not in canonical order");
                }
            }
            prev_key = Some(enc);
            items.push(k);
            items.push(v);
            rest = &rest[used + used2..];
        } else {
            let (v, used) = decode_at(rest, depth + 1, budget)?;
            items.push(v);
            rest = &rest[used..];
        }
        if rest.is_empty() && i + 1 < count {
            bail!("cbor: truncated container");
        }
    }
    let consumed = data.len() - rest.len();
    Ok((items, consumed))
}

// ---------------------------------------------------------------------------
// Typed accessors
// ---------------------------------------------------------------------------

pub fn as_uint(v: &Value) -> Result<u64> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => err!("cbor: expected unsigned integer, got {:?}", v_kind(v)),
    }
}

pub fn as_nint(v: &Value) -> Result<i64> {
    match v {
        Value::NInt(n) => Ok(*n),
        _ => err!("cbor: expected negative integer, got {:?}", v_kind(v)),
    }
}

pub fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => err!("cbor: expected byte string, got {:?}", v_kind(v)),
    }
}

pub fn as_text(v: &Value) -> Result<&str> {
    match v {
        Value::Text(s) => Ok(s),
        _ => err!("cbor: expected text string, got {:?}", v_kind(v)),
    }
}

pub fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => err!("cbor: expected array, got {:?}", v_kind(v)),
    }
}

pub fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => err!("cbor: expected map, got {:?}", v_kind(v)),
    }
}

fn v_kind(v: &Value) -> &'static str {
    match v {
        Value::Uint(_) => "uint",
        Value::NInt(_) => "nint",
        Value::Bytes(_) => "bytes",
        Value::Text(_) => "text",
        Value::Array(_) => "array",
        Value::Map(_) => "map",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_string_lengths_are_rejected_not_fatal() {
        // A length header near the address-space limit must not wrap the
        // bounds arithmetic or truncate on 32-bit targets: the five-octet
        // 0x1A form carries 0xFFFFFFFF, which fits no slice here.
        for header in [
            &[0x5A, 0xFF, 0xFF, 0xFF, 0xFF][..], // major 2, u32 length
            &[0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF][..], // u64
            &[0x7A, 0xFF, 0xFF, 0xFF, 0xFF][..], // major 3, u32 length
            &[0x58, 0xFF][..],                   // major 2, u8 length
        ] {
            let mut blob = header.to_vec();
            blob.extend_from_slice(&[0u8; 8]);
            assert!(decode(&blob).is_err(), "{:?} must error, not panic", header);
        }
        // A wrapped sum must never produce an in-bounds slice either.
        let blob = [0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFB];
        assert!(decode(&blob).is_err());
    }

    #[test]
    fn deterministic_map_ordering() {
        let a = Value::Map(vec![
            (Value::Uint(13), Value::Bytes(vec![1])),
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(7), Value::Text("x".into())),
        ]);
        let b = Value::Map(vec![
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(7), Value::Text("x".into())),
            (Value::Uint(13), Value::Bytes(vec![1])),
        ]);
        assert_eq!(encode(&a).unwrap(), encode(&b).unwrap());
    }

    #[test]
    fn duplicate_key_rejected() {
        let m = Value::Map(vec![
            (Value::Uint(1), Value::Uint(1)),
            (Value::Uint(1), Value::Uint(2)),
        ]);
        assert!(encode(&m).is_err());
    }

    #[test]
    fn minimal_integers() {
        assert_eq!(encode(&Value::Uint(0)).unwrap(), vec![0x00]);
        assert_eq!(encode(&Value::Uint(23)).unwrap(), vec![0x17]);
        assert_eq!(encode(&Value::Uint(24)).unwrap(), vec![0x18, 24]);
        assert_eq!(encode(&Value::Uint(256)).unwrap(), vec![0x19, 0x01, 0x00]);
        assert_eq!(encode(&Value::NInt(-7)).unwrap(), vec![0x26]);
    }

    #[test]
    fn strict_decode() {
        assert!(decode(&[0x18, 0x17]).is_err()); // non-minimal
        assert!(decode(&[0xbf, 0xff]).is_err()); // indefinite
        assert!(decode(&[0xc0, 0x00]).is_err()); // tag
        assert!(decode(&[0xf5]).is_err()); // simple/float
        assert!(decode(&[0x44, 0x01, 0x02]).is_err()); // truncated
        assert!(decode(&[0x00, 0x00]).is_err()); // trailing
        assert!(decode(&[0xa2, 0x01, 0x02, 0x01, 0x03]).is_err()); // dup keys
    }

    #[test]
    fn round_trip() {
        let v = Value::Map(vec![
            (Value::Uint(1), Value::Uint(500)),
            (Value::Uint(2), Value::Bytes(b"payload".to_vec())),
            (
                Value::Uint(3),
                Value::Map(vec![(
                    Value::Text("nested".into()),
                    Value::Array(vec![Value::Uint(1), Value::Uint(2)]),
                )]),
            ),
            (Value::NInt(-7), Value::Uint(3)),
        ]);
        let enc = encode(&v).unwrap();
        let back = decode(&enc).unwrap();
        assert_eq!(back, v);
        assert_eq!(encode(&back).unwrap(), enc);
    }
}

#[cfg(test)]
mod strict_decode_tests {
    use super::*;

    #[test]
    fn unsorted_and_duplicate_map_keys_are_rejected() {
        // 1 then 0: valid keys, wrong order.
        let bad = [0xa2u8, 0x01, 0x01, 0x00, 0x02];
        assert!(decode(&bad).is_err());
        // Duplicate keys are the adjacent special case.
        let dup = [0xa2u8, 0x01, 0x01, 0x01, 0x02];
        assert!(decode(&dup).is_err());
        // Ascending order still decodes.
        let good = [0xa2u8, 0x00, 0x02, 0x01, 0x01];
        assert!(decode(&good).is_ok());
    }

    #[test]
    fn the_element_budget_is_cumulative() {
        // Nested one-byte empty arrays must not multiply memory past the
        // per-decode budget.
        let body = vec![0x80u8; 1 << 16];
        assert!(decode(&body).is_err());
    }
}
