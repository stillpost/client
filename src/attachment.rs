//! Attachment chunking and encryption.
//!
//! A file is split into 1 MiB chunks. Each chunk is AES-256-GCM sealed
//! under the attachment content key, with the chunk index in the nonce.
//! The manifest is a [`pamp::Attachment`] and carries the content key and
//! one [`pamp::ChunkRef`] per chunk.
//!
//! Sealing strips metadata first (content draft, "Media hygiene"; see
//! [`crate::hygiene`]): a type this client cannot clean is refused.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pamp::{Attachment, ChunkRef};
use sha2::{Digest, Sha256};

use crate::client::{Error, Result};

pub const CHUNK_SIZE: usize = 1 << 20;

/// A sealed attachment and its chunk ciphertexts.
pub struct SealedAttachment {
    pub attachment: Attachment,
    pub chunks: Vec<Vec<u8>>,
}

/// Seals `data` under `content_key`.
pub fn seal(data: &[u8], mime: &str, content_key: [u8; 32]) -> Result<SealedAttachment> {
    let clean = crate::hygiene::strip(mime, data)?;
    seal_raw(&clean, mime, content_key)
}

/// [`seal`] for bytes already prepared: metadata stripped, maybe
/// compressed. The caller is responsible for the hygiene step.
pub fn seal_raw(data: &[u8], mime: &str, content_key: [u8; 32]) -> Result<SealedAttachment> {
    let cipher =
        Aes256Gcm::new_from_slice(&content_key).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut chunks = Vec::new();
    let mut refs = Vec::new();
    for (i, part) in data.chunks(CHUNK_SIZE).enumerate() {
        let nonce = nonce_for(i as u64);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), part)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        refs.push(ChunkRef {
            hash: Sha256::digest(&ct).into(),
            size: ct.len() as u64,
            bearer_profile: 1,
        });
        chunks.push(ct);
    }
    Ok(SealedAttachment {
        attachment: Attachment {
            mime: mime.to_string(),
            size: data.len() as u64,
            content_key,
            chunks: refs,
        },
        chunks,
    })
}

/// Opens a sealed attachment and checks every chunk hash.
pub fn open(att: &Attachment, chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    if att.chunks.len() != chunks.len() {
        return Err(Error::Crypto("attachment: chunk count".into()));
    }
    let cipher =
        Aes256Gcm::new_from_slice(&att.content_key).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut out = Vec::with_capacity(att.size as usize);
    for (i, (r, ct)) in att.chunks.iter().zip(chunks).enumerate() {
        let hash: [u8; 32] = Sha256::digest(ct).into();
        if hash != r.hash || ct.len() as u64 != r.size {
            return Err(Error::Crypto("attachment: chunk hash".into()));
        }
        let nonce = nonce_for(i as u64);
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        out.extend_from_slice(&pt);
    }
    if out.len() as u64 != att.size {
        return Err(Error::Crypto("attachment: size".into()));
    }
    Ok(out)
}

/// The receiver's check after opening (content draft, "Media hygiene":
/// a receiving client SHOULD verify emptiness and say so): what metadata
/// the sender's client left in, to be shown as a sender-client defect.
pub fn check(att: &Attachment, data: &[u8]) -> Vec<String> {
    crate::hygiene::residue(&att.mime, data)
}

fn nonce_for(index: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    nonce
}
