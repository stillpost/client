//! SFrame (RFC 9605), cipher suite AES_256_GCM_SHA512_128 (suite 0x0005),
//! the SPT/1 media profile (§16.3). Direct port of the web client's
//! `sframe.ts` and pinned to the same RFC 9605 Appendix C vectors.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

pub const SUITE: u16 = 0x0005;
const NK: usize = 32;
const NN: usize = 12;
const NT: usize = 16;

/// Compact header: config byte |X|K(3)|Y|C(3)| then KID, then CTR (§4.3).
pub fn encode_header(kid: u64, ctr: u64) -> Vec<u8> {
    let kb = minimal(kid);
    let cb = minimal(ctr);
    let x = kid >= 8;
    let y = ctr >= 8;
    let mut config: u8 = 0;
    if x {
        config |= 0x80 | ((kb.len() as u8 - 1) << 4);
    } else {
        config |= (kid as u8) << 4;
    }
    if y {
        config |= 0x08 | (cb.len() as u8 - 1);
    } else {
        config |= ctr as u8;
    }
    let mut out =
        Vec::with_capacity(1 + if x { kb.len() } else { 0 } + if y { cb.len() } else { 0 });
    out.push(config);
    if x {
        out.extend_from_slice(&kb);
    }
    if y {
        out.extend_from_slice(&cb);
    }
    out
}

/// Decodes a header; returns (KID, CTR, header length).
pub fn decode_header(b: &[u8]) -> Result<(u64, u64, usize), &'static str> {
    if b.is_empty() {
        return Err("sframe: empty");
    }
    let c = b[0];
    let x = c & 0x80 != 0;
    let k = ((c >> 4) & 0x07) as usize;
    let y = c & 0x08 != 0;
    let n = (c & 0x07) as usize;
    let mut o = 1usize;
    let kid = if x {
        if b.len() < o + k + 1 {
            return Err("sframe: short header");
        }
        let v = read_be(&b[o..o + k + 1])?;
        o += k + 1;
        v
    } else {
        k as u64
    };
    let ctr = if y {
        if b.len() < o + n + 1 {
            return Err("sframe: short header");
        }
        let v = read_be(&b[o..o + n + 1])?;
        o += n + 1;
        v
    } else {
        n as u64
    };
    Ok((kid, ctr, o))
}

fn minimal(v: u64) -> Vec<u8> {
    let mut b: Vec<u8> = v
        .to_be_bytes()
        .iter()
        .skip_while(|&&x| x == 0)
        .copied()
        .collect();
    if b.is_empty() {
        b.push(0);
    }
    b
}

fn read_be(b: &[u8]) -> Result<u64, &'static str> {
    if b.len() > 8 {
        return Err("sframe: value out of range");
    }
    let mut v: u64 = 0;
    for &x in b {
        v = (v << 8) | x as u64;
    }
    Ok(v)
}

fn be64(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// One SFrame key: the derived 32-octet key and 12-octet salt for a KID.
#[derive(Clone)]
pub struct SFrameKey {
    pub kid: u64,
    pub raw_key: [u8; NK],
    pub salt: [u8; NN],
}

/// Key schedule (§4.4.2): extract with an empty salt, expand with labels
/// naming the KID and suite, SHA-512 for this suite.
pub fn derive_key(kid: u64, base_key: &[u8]) -> SFrameKey {
    let suite = SUITE.to_be_bytes();
    let label = |what: &str| {
        let mut info = format!("SFrame 1.0 Secret {what} ").into_bytes();
        info.extend_from_slice(&be64(kid));
        info.extend_from_slice(&suite);
        info
    };
    let hk = Hkdf::<Sha512>::new(Some(&[]), base_key);
    let mut key = SFrameKey {
        kid,
        raw_key: [0u8; NK],
        salt: [0u8; NN],
    };
    hk.expand(&label("key"), &mut key.raw_key)
        .expect("sframe: key expansion");
    hk.expand(&label("salt"), &mut key.salt)
        .expect("sframe: salt expansion");
    key
}

fn nonce(salt: &[u8; NN], ctr: u64) -> Nonce<U12> {
    let mut n = [0u8; NN];
    n[NN - 8..].copy_from_slice(&be64(ctr));
    for i in 0..NN {
        n[i] ^= salt[i];
    }
    Nonce::from(n)
}

/// Encrypts one frame: header ‖ AEAD(key, salt ⊕ ctr, header ‖ metadata, pt).
pub fn encrypt(
    k: &SFrameKey,
    ctr: u64,
    plaintext: &[u8],
    metadata: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let header = encode_header(k.kid, ctr);
    let cipher = Aes256Gcm::new((&k.raw_key).into());
    let mut aad = header.clone();
    aad.extend_from_slice(metadata);
    let ct = cipher
        .encrypt(
            &nonce(&k.salt, ctr),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "sframe: encrypt failed")?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts one frame with the key for its KID; errors on any failure.
pub fn decrypt(
    keys: &[(u64, SFrameKey)],
    frame: &[u8],
    metadata: &[u8],
) -> Result<(u64, u64, Vec<u8>), &'static str> {
    let (kid, ctr, len) = decode_header(frame)?;
    let k = keys
        .iter()
        .find(|(id, _)| *id == kid)
        .map(|(_, k)| k)
        .ok_or("sframe: unknown KID")?;
    if frame.len() < len + NT {
        return Err("sframe: short frame");
    }
    let cipher = Aes256Gcm::new((&k.raw_key).into());
    let mut aad = frame[..len].to_vec();
    aad.extend_from_slice(metadata);
    let pt = cipher
        .decrypt(
            &nonce(&k.salt, ctr),
            Payload {
                msg: &frame[len..],
                aad: &aad,
            },
        )
        .map_err(|_| "sframe: decrypt failed")?;
    Ok((kid, ctr, pt))
}

/// SPT/1 media base key for one sender (§16.4): HKDF-SHA-256 over the call
/// secret, labelled with the sender's KID. Each side encrypts only under its
/// own KID and decrypts only the other's.
pub fn media_base_key(call_secret: &[u8], kid: u8) -> [u8; 32] {
    let mut info = b"Stillpost SPT/1 call media key ".to_vec();
    info.push(kid);
    let hk = Hkdf::<Sha256>::new(Some(&[]), call_secret);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("sframe: media base key");
    out
}
