//! PAMP protocol core: types, key schedule, ratchet, CBOR.
//!
//! This crate has no I/O, no async and no networking. It is the part that
//! can be tested against the test vectors without a runtime.

pub mod cbor;
pub mod content;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod locator;
pub mod relay;
pub mod rooms;
pub mod session;
pub mod sync;

pub use cbor::{Value, decode, encode};
pub use content::{Attachment, ChunkRef, Content, Poll, ViewOnce};
pub use envelope::{Envelope, EnvelopeEntry, EnvelopeFile};
pub use error::{Error, Result};
pub use identity::{DeviceEntry, IntroKey, OneTimeKem, Revocation, Roster, SuccessionStatement};
pub use locator::{HomeEntry, KtProof, LocatorRecord};
pub use relay::{
    Ack, BearerCapabilities, DeliveryCapability, DepositRequest, FailureReport, FetchRequest,
    RelayError,
};
pub use rooms::{Candidate, ChannelPost, DsTakeover, RoomCommit, RoomCreate};
pub use session::{HybridKemCt, HybridKemPk, Rekey, SessionInit};
pub use sync::{BackupContainer, ConversationEntry, ReadWatermark, SyncBlob, SyncPayload};

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

pub type AccountId = [u8; 48];
pub type DeviceId = [u8; 16];
pub type SessionId = [u8; 32];
pub type RoomId = [u8; 32];

pub const ACCOUNT_ID_FULL: usize = 48;
pub const ACCOUNT_ID_COMMIT: usize = 32;
pub const DEVICE_ID_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeySchedule {
    pub salt0: [u8; 64],
    pub prk: [u8; 64],
    pub k_root: [u8; 64],
    pub k_chain: [u8; 64],
    pub k_msg: [u8; 32],
    pub k_mac: [u8; 32],
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(salt).expect("hmac key");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha512>::from_prk(prk).expect("prk");
    hk.expand(info, out).expect("expand");
}

pub fn key_schedule(
    account_a: &AccountId,
    account_b: &AccountId,
    ss_intro: &[u8; 64],
    ss_psk: &[u8; 32],
) -> KeySchedule {
    // salt0 = SHA-512("pamp/salt0/1" || account_id_A || account_id_B)
    use sha2::Digest;
    let mut h = Sha512::new();
    h.update(b"pamp/salt0/1");
    h.update(account_a);
    h.update(account_b);
    let salt0: [u8; 64] = h.finalize().into();

    let mut ikm = [0u8; 96];
    ikm[..64].copy_from_slice(ss_intro);
    ikm[64..].copy_from_slice(ss_psk);

    let prk = hkdf_extract(&salt0, &ikm);

    let mut k_root = [0u8; 64];
    hkdf_expand(&prk, b"pamp/root/1", &mut k_root);

    let mut k_chain = [0u8; 64];
    hkdf_expand(&k_root, b"pamp/chain/1", &mut k_chain);

    let mut k_msg = [0u8; 32];
    hkdf_expand(&k_chain, b"pamp/msg/1", &mut k_msg);

    let mut k_mac = [0u8; 32];
    hkdf_expand(&k_chain, b"pamp/mac/1", &mut k_mac);

    KeySchedule {
        salt0,
        prk,
        k_root,
        k_chain,
        k_msg,
        k_mac,
    }
}

pub fn chain_advance(k_chain: &[u8; 64]) -> [u8; 64] {
    let mut out = [0u8; 64];
    hkdf_expand(k_chain, b"pamp/ck/next/1", &mut out);
    out
}

pub fn heal(k_chain: &[u8; 64], rekey_secret: &[u8; 64]) -> [u8; 64] {
    use sha2::Digest;
    let mut h = Sha512::new();
    h.update(b"pamp/rekey/salt/1");
    let salt: [u8; 64] = h.finalize().into();
    let mut ikm = [0u8; 128];
    ikm[..64].copy_from_slice(k_chain);
    ikm[64..].copy_from_slice(rekey_secret);
    let prk = hkdf_extract(&salt, &ikm);
    let mut out = [0u8; 64];
    hkdf_expand(&prk, b"pamp/rekey/1", &mut out);
    out
}

pub fn message_keys(k_chain: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut kmk = [0u8; 32];
    let mut kmac = [0u8; 32];
    hkdf_expand(k_chain, b"pamp/msg/1", &mut kmk);
    hkdf_expand(k_chain, b"pamp/mac/1", &mut kmac);
    (kmk, kmac)
}

// --- helpers for tests ---

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr64(s: &str) -> [u8; 64] {
        hex_decode(s).try_into().unwrap()
    }
    fn arr32(s: &str) -> [u8; 32] {
        hex_decode(s).try_into().unwrap()
    }
    fn arr48(s: &str) -> [u8; 48] {
        hex_decode(s).try_into().unwrap()
    }

    #[test]
    fn vector1() {
        let a = arr48(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        );
        let b = arr48(
            "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        );
        let ss_intro = arr64(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        );
        let ss_psk = [0u8; 32];
        let ks = key_schedule(&a, &b, &ss_intro, &ss_psk);
        assert_eq!(
            ks.salt0,
            arr64(
                "8cd66b419372c8719bf40d80f573f149d0400523700b8a2bb183138fd26bd5064ff128058891c93f85f47241ccccad73bbf02d8e3510f300071f982ff219ac90"
            )
        );
        assert_eq!(
            ks.prk,
            arr64(
                "afe641cfcefcf53275d3465b3ec50f66640b457770ed77f34fb123ba8c5a6bb25868fe80a343116d50b8741173e30f82a32c6913513dc2185e089a89d9c0a1aa"
            )
        );
        assert_eq!(
            ks.k_root,
            arr64(
                "819ee70f1c557bcd17cd76afe8788bd25cf490d0c7e56206add1e1ca402aae2465f58a3d3bd47fd08cfc632fd42fc71bf98709953f3e7136361baba079c0ba32"
            )
        );
        assert_eq!(
            ks.k_chain,
            arr64(
                "be494188e65d59bffbb0b53ff91cf7f9f01c11367d054b968e1639ed2ecb867c3bab05db9d6bcc471cce770eaba0cee439e8ed01fd7df13a4e2daab18f98a259"
            )
        );
        assert_eq!(
            ks.k_msg,
            arr32("54a2b9086303ed480182602da748a828e8b2b005e5f758c3a52435dab3a14bb6")
        );
        assert_eq!(
            ks.k_mac,
            arr32("3a01eb5ebcd1b094b374494723a1be6b05b1fbc53da23ebe0eedd55a6153b1f5")
        );
    }

    #[test]
    fn vector4() {
        let ck0 = arr64(
            "be494188e65d59bffbb0b53ff91cf7f9f01c11367d054b968e1639ed2ecb867c3bab05db9d6bcc471cce770eaba0cee439e8ed01fd7df13a4e2daab18f98a259",
        );
        let (mk0, mac0) = message_keys(&ck0);
        assert_eq!(
            mk0,
            arr32("54a2b9086303ed480182602da748a828e8b2b005e5f758c3a52435dab3a14bb6")
        );
        assert_eq!(
            mac0,
            arr32("3a01eb5ebcd1b094b374494723a1be6b05b1fbc53da23ebe0eedd55a6153b1f5")
        );
        let ck1 = chain_advance(&ck0);
        assert_eq!(
            ck1,
            arr64(
                "fa36a607cd9dfb940073a0d7869d3dc2c3b0b0506a05e96b32fb375de261d87e487599a669b1ead726360b523275425c99ba9c3e09c2378636537e3b3fce7d15"
            )
        );
        let (mk1, mac1) = message_keys(&ck1);
        assert_eq!(
            mk1,
            arr32("c7ef413ec3c24bb09084bf78da99cec1646a155ef938cd2889c10ce05efcf4cb")
        );
        assert_eq!(
            mac1,
            arr32("779dd804510c8ffd8511756328d5718c9b65fae0b916577ec0b28c50124d51b4")
        );
    }

    #[test]
    fn vector5() {
        let ck0 = arr64(
            "be494188e65d59bffbb0b53ff91cf7f9f01c11367d054b968e1639ed2ecb867c3bab05db9d6bcc471cce770eaba0cee439e8ed01fd7df13a4e2daab18f98a259",
        );
        let r = arr64(
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
        );
        let healed = heal(&ck0, &r);
        assert_eq!(
            healed,
            arr64(
                "331d42bed48ad64ea09d75dcfb705ac21649d976b065864e9955fd17955f3e91cedfa238d581acf9138c6f65f02b56ca6b5059a00f370f5bec19bf3241d0c45b"
            )
        );
        let (mk, mac) = message_keys(&healed);
        assert_eq!(
            mk,
            arr32("c9427559e370e20ca6d927f31c935b65debed8ce56a517cf9b9e76a1995385a6")
        );
        assert_eq!(
            mac,
            arr32("352bb40d02dc7a953df25275582ce1471b2a4f653c033ba8ceffa22bad7da3ed")
        );
    }
}
