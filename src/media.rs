//! Attachments (content draft, "Attachment (type 2)"): the message carries
//! the manifest (mime, size, attachment key, chunk refs), and the bytes
//! travel out of band. This client moves them through two paths that
//! need no home:
//!
//! - **The media store**, `{storage}/media/{hash}`: each sealed chunk by
//!   its SHA-256 hash, the common address the draft names.
//! - **Envelope files**: a chunk rides as an entry whose mailbox token is
//!   its hash, next to any message entries. A reader takes the entries it
//!   is missing chunks for (its attachment messages' manifests) and skips
//!   the rest.
//!
//! Sealing strips metadata first ([`crate::hygiene`]). Compression is
//! optional and happens before sealing, over the whole file: gzip, with
//! the mime set to `application/gzip`, so a receiver knows to decompress
//! (the original mime is not carried; the file's own type survives
//! inside). A message's own plaintext is never compressed (architecture
//! draft: compression before encryption leaks length).
//!
//! Sending the manifest through the relay and the chunks through a file is
//! one hand-off in two parts; the draft's other paths ("over the relay as a
//! separate upload", BLE) need a chunk transfer this revision does not
//! define, pinned in `pamp-spec/STATUS.md`.

use std::io::{Read, Write};
use std::path::Path;

use pamp::cbor::{decode, encode};
use sha2::{Digest, Sha256};

use crate::client::{
    AccountId, Client, Error, Result, StoredMessage, hex_encode, now_secs, size_class,
};
use crate::transport::Transport;

/// Where a client keeps sealed chunks.
pub fn media_dir(storage: &Path) -> std::path::PathBuf {
    storage.join("media")
}

impl Client {
    fn put_media(&self, sealed: &[u8]) -> Result<[u8; 32]> {
        let hash: [u8; 32] = Sha256::digest(sealed).into();
        let dir = media_dir(&self.config.storage);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(hex_encode(&hash));
        if !path.exists() {
            std::fs::write(&path, sealed)?;
        }
        Ok(hash)
    }

    /// A sealed chunk from the media store, if it is held.
    pub fn media_chunk(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        std::fs::read(media_dir(&self.config.storage).join(hex_encode(hash))).ok()
    }

    /// The chunk hashes this client's attachment messages name but the
    /// media store does not hold: what an envelope file can still supply.
    pub fn wanted_chunks(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for m in &self.messages {
            if m.content_type != 2 {
                continue;
            }
            let Ok(att) = decode(&m.payload()).and_then(|v| pamp::Attachment::from_value(&v))
            else {
                continue;
            };
            for c in att.chunks {
                if !out.contains(&c.hash) && self.media_chunk(&c.hash).is_none() {
                    out.push(c.hash);
                }
            }
        }
        out
    }

    /// Seals `data` as an attachment of `mime`, gzip-compressed first when
    /// `gzip`, sends the manifest to every device of `account`, and keeps
    /// the sealed chunks in the media store. Returns the chunk hashes, to
    /// hand over in an envelope file ([`Client::write_chunk_file`]).
    pub fn send_attachment(
        &mut self,
        account: &AccountId,
        data: &[u8],
        mime: &str,
        gzip: bool,
        transport: &dyn Transport,
        capability: &[u8],
    ) -> Result<Vec<[u8; 32]>> {
        use rand::RngCore;
        // Metadata goes first, when the mime still says what the file is;
        // compression is then over the clean bytes.
        let clean = crate::hygiene::strip(mime, data)?;
        let (bytes, mime) = if gzip {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&clean)?;
            (enc.finish()?, "application/gzip".to_string())
        } else {
            (clean, mime.to_string())
        };
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let sealed = crate::attachment::seal_raw(&bytes, &mime, key)?;
        let mut hashes = Vec::new();
        for chunk in &sealed.chunks {
            hashes.push(self.put_media(chunk)?);
        }
        let payload = encode(&sealed.attachment.to_value())?;
        self.send_with(account, 2, &payload, 0, transport, capability)?;
        Ok(hashes)
    }

    /// Writes sealed chunks as an envelope file at `path`: one entry per
    /// chunk, its mailbox token the chunk hash, padded to its size class.
    /// Unsigned (it names no device). Returns the entry count.
    pub fn write_chunk_file(&self, chunks: &[[u8; 32]], path: &Path) -> Result<usize> {
        let mut entries = Vec::new();
        for hash in chunks {
            let Some(body) = self.media_chunk(hash) else {
                continue;
            };
            entries.push(pamp::EnvelopeEntry {
                mailbox_token: *hash,
                size_class: size_class(body.len()),
                time_class: 0,
                body,
                nonce: [0u8; 12],
            });
        }
        if entries.is_empty() {
            return Err(Error::NotFound("none of these chunks is held".into()));
        }
        let n = entries.len();
        Client::write_envelope_file(
            path,
            &pamp::EnvelopeFile {
                version: 1,
                entries,
                signature: Vec::new(),
            },
        )?;
        Ok(n)
    }

    /// Takes the chunk entries of an envelope file into the media store:
    /// an entry whose token is a wanted chunk hash. Returns how many were
    /// taken.
    pub(crate) fn take_chunks(&mut self, file: &pamp::EnvelopeFile) -> usize {
        let wanted = self.wanted_chunks();
        let mut n = 0;
        for entry in &file.entries {
            if wanted.contains(&entry.mailbox_token) {
                if self.put_media(&entry.body).is_ok() {
                    n += 1;
                }
            }
        }
        n
    }

    /// The attachment messages with one account, oldest first.
    pub fn attachments(&self, account: &AccountId) -> Vec<&StoredMessage> {
        let hex = hex_encode(account);
        self.messages
            .iter()
            .filter(|m| m.content_type == 2 && m.peer == hex)
            .collect()
    }

    /// Saves the `n`-th attachment message (1-based) with `account` to
    /// `dest`, decompressing when its mime says gzip. Fails, naming what
    /// is missing, until every chunk is held.
    pub fn save_attachment(&self, account: &AccountId, n: usize, dest: &Path) -> Result<u64> {
        let m = self
            .attachments(account)
            .get(n.saturating_sub(1))
            .ok_or_else(|| Error::NotFound(format!("no attachment {n} with this account")))
            .map(|m| (*m).clone())?;
        let att = pamp::Attachment::from_value(&decode(&m.payload())?)?;
        let mut chunks = Vec::new();
        for c in &att.chunks {
            let chunk = self.media_chunk(&c.hash).ok_or_else(|| {
                Error::NotFound(format!(
                    "chunk {} is missing: hand over the chunk file again",
                    hex_encode(&c.hash[..4])
                ))
            })?;
            chunks.push(chunk);
        }
        let raw = crate::attachment::open(&att, &chunks)?;
        let data = if att.mime == "application/gzip" {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(raw.as_slice()).read_to_end(&mut out)?;
            out
        } else {
            raw
        };
        std::fs::write(dest, &data)?;
        Ok(data.len() as u64)
    }

    /// Makes sure this account's BLE secret exists (see the `ble`
    /// module) and returns its hint windows for discovery.
    pub fn ble_advert(&mut self) -> Result<[[u8; 8]; 3]> {
        let secret = self.ble_secret()?;
        Ok(pamp::fragment::ble_hint_windows(&secret, now_secs()))
    }

    /// A one-line description of an attachment manifest.
    pub fn attachment_line(att: &pamp::Attachment) -> String {
        format!("{} ({}), {} chunk(s)", att.mime, att.size, att.chunks.len())
    }
}
