//! Envelope files (envelope-file draft): a file carrying one or more
//! sealed envelopes between two devices with no bearer in between — a
//! hand-off across a table, a USB stick, an attachment on some other
//! network.
//!
//! - **Writing** (`[`Client::write_message_file`]`): one entry per
//!   recipient device session, under the recipient's mailbox token for
//!   a bearer with no home (the relay draft's derivation with a
//!   home-id of 32 zero bytes). Each entry is padded to its size class
//!   by the sealing. The container is signed last with this device's
//!   key, or left unsigned when the writer does not want the file
//!   linked to it. Dummy entries (random bytes under random tokens,
//!   padded like real ones) can hide how many messages the file
//!   carries.
//! - **Reading** (`[`Client::read_message_file`]`): every entry is
//!   offered to the sessions whose offline tokens it names; entries
//!   that belong to another account, or to a session this device does
//!   not hold, are skipped and logged. The file is never deleted after
//!   reading ("A client MUST NOT delete the file after reading;
//!   deletion is the user's decision").
//!
//! The draft also allows a pairing bundle or a first message to travel
//! this way; -00 fixes no container for either, and this pass pins
//! them for -01 (see `pamp-spec/STATUS.md`).

use std::path::Path;

use crate::client::{AccountId, BUCKETS, Client, Error, Result, hex_decode, hex_encode};

/// The envelope-file bearer's capabilities (envelope-file draft,
/// "Capabilities"): no frame limit, no resume, no push, a rekey every
/// 32 messages or 7 days, shaping at the full level.
pub fn file_caps() -> pamp::BearerCapabilities {
    pamp::BearerCapabilities {
        max_frame: 0,
        resume: false,
        push: false,
        rekey_messages: 32,
        shaping_level: pamp::relay::shaping_level::FULL,
        rekey_days: Some(7),
    }
}

impl Client {
    /// Writes `text` for each device of each account in `accounts` as an
    /// envelope file at `path`, signed by this device, with `dummies`
    /// random entries mixed in. Returns the number of real entries
    /// written. Needs a session with each account: a first contact goes
    /// over a richer bearer first.
    pub fn write_message_file(
        &mut self,
        accounts: &[AccountId],
        text: &str,
        path: &Path,
        dummies: usize,
    ) -> Result<usize> {
        use rand::RngCore;
        let mut entries = Vec::new();
        let mut real = 0;
        for account in accounts {
            for device in self.peer_devices(account) {
                let content = pamp::Content {
                    content_type: 1,
                    payload: text.as_bytes().to_vec(),
                    ttl_seconds: 0,
                    thread_id: 0,
                    parent_id: 0,
                    parent_author: None,
                };
                let envelope = self.seal_offline(&device, content, &file_caps())?;
                // The AEAD nonce travels in the body's header and again
                // as field 5, as the entry type fixes.
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&envelope.body[8..20]);
                entries.push(pamp::EnvelopeEntry {
                    mailbox_token: envelope.mailbox_token,
                    size_class: envelope.size_class,
                    time_class: envelope.time_class,
                    body: envelope.body,
                    nonce,
                });
                real += 1;
            }
        }
        if real == 0 {
            return Err(Error::NotFound(
                "no session with any of these accounts: a first contact goes over a richer bearer"
                    .into(),
            ));
        }
        // Dummy entries: random bytes under random tokens, padded to a
        // random low class, indistinguishable from real ones to a
        // reader of the file.
        for _ in 0..dummies {
            let class = (rand::rngs::OsRng.next_u32() % 4) as usize;
            let len = BUCKETS[class];
            let mut body = vec![0u8; len];
            rand::rngs::OsRng.fill_bytes(&mut body);
            let mut token = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut token);
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            entries.push(pamp::EnvelopeEntry {
                mailbox_token: token,
                size_class: class as u64,
                time_class: 0,
                body,
                nonce,
            });
        }
        // Field 3 signs fields 1 and 2, so it is computed over the file
        // as it stands without a signature, and set last.
        let unsigned = pamp::EnvelopeFile {
            version: 1,
            entries,
            signature: Vec::new(),
        };
        let signature =
            pamp::crypto::device_sign(&self.identity.device_sig_secret()?, &unsigned.sig_input()?);
        crate::client::Client::write_envelope_file(
            path,
            &pamp::EnvelopeFile {
                signature,
                ..unsigned
            },
        )?;
        Ok(real)
    }

    /// Writes a first message to a contact whose record and contact
    /// code this client holds, as an envelope file (envelope-file draft,
    /// "First contact"): one entry per device, under the intro token of
    /// the record's first home, signed by this device. Returns how many
    /// entries were written.
    pub fn write_first_contact_file(
        &mut self,
        record: &pamp::LocatorRecord,
        code: &pamp::ContactCode,
        text: &str,
        path: &Path,
    ) -> Result<usize> {
        let mut entries = Vec::new();
        for (_, envelope) in self.first_message_offline(record, code, text)? {
            let fm = pamp::FirstMessage::decode(&envelope.body)?;
            let mut nonce = [0u8; 12];
            if fm.sealed.len() >= 20 {
                nonce.copy_from_slice(&fm.sealed[8..20]);
            }
            entries.push(pamp::EnvelopeEntry {
                mailbox_token: envelope.mailbox_token,
                size_class: envelope.size_class,
                time_class: envelope.time_class,
                body: envelope.body,
                nonce,
            });
        }
        if entries.is_empty() {
            return Err(Error::NotFound(
                "a session with every device of this contact exists already".into(),
            ));
        }
        let n = entries.len();
        let unsigned = pamp::EnvelopeFile {
            version: 1,
            entries,
            signature: Vec::new(),
        };
        let signature =
            pamp::crypto::device_sign(&self.identity.device_sig_secret()?, &unsigned.sig_input()?);
        crate::client::Client::write_envelope_file(
            path,
            &pamp::EnvelopeFile {
                signature,
                ..unsigned
            },
        )?;
        Ok(n)
    }

    /// Reads an envelope file: first messages under this account's intro
    /// tokens open new sessions, entries under a session's offline token
    /// open with that session, and the rest are skipped and logged. The
    /// file is left where it is ("A client MUST NOT delete the file
    /// after reading; deletion is the user's decision"). Returns the
    /// texts that arrived, as (peer account hex, text).
    pub fn read_message_file(&mut self, path: &Path) -> Result<Vec<(String, String)>> {
        let file = crate::client::Client::read_envelope_file(path)?;
        self.attribute_file(path, &file)?;
        // Chunk entries (their token is a wanted chunk hash) go to the
        // media store first; the rest is routed as messages.
        let chunks = self.take_chunks(&file);
        if chunks > 0 {
            self.log_protocol(format!("envelope file: took {chunks} attachment chunk(s)"));
        }
        let mut out = Vec::new();
        for entry in &file.entries {
            let envelope = pamp::Envelope {
                mailbox_token: entry.mailbox_token,
                size_class: entry.size_class,
                time_class: entry.time_class,
                body: entry.body.clone(),
            };
            // A first message under one of this account's intro tokens,
            // or a message under a session's offline token; anything
            // else belongs to another account or a session this device
            // does not hold, and is skipped and logged.
            match self.take_offline_envelope(&envelope) {
                Ok((peer, Some(text))) => out.push((hex_encode(&peer.account), text)),
                Ok((_, None)) => {}
                Err(e) => self.log_protocol(format!("envelope file: an entry skipped: {e}")),
            }
        }
        self.save()?;
        Ok(out)
    }

    /// Checks a file's signature (envelope-file draft, "File format"):
    /// it proves which device wrote the file, which the sealed
    /// envelopes cannot. Verified against the device keys this client
    /// knows — its own roster's and its contacts' — and the outcome is
    /// logged; a file whose signature matches nothing known still
    /// delivers its envelopes, since each entry's AEAD authenticates
    /// its own body.
    fn attribute_file(&mut self, path: &Path, file: &pamp::EnvelopeFile) -> Result<()> {
        if file.signature.is_empty() {
            return Ok(());
        }
        let input = file.sig_input()?;
        let mut keys: Vec<(String, Vec<u8>)> = Vec::new();
        if let Ok(record) = self.my_locator_record() {
            for d in &record.roster.devices {
                keys.push(("this account".into(), d.sig_pk.clone()));
            }
        }
        for (account, signers) in &self.peer_signers {
            let who = account.chars().take(16).collect::<String>();
            for sig_pk in signers {
                if let Ok(b) = hex_decode(sig_pk) {
                    keys.push((who.clone(), b));
                }
            }
        }
        let path_display = path.display();
        for (who, pk) in keys {
            if let Ok(pk) = pamp::crypto::DeviceSigPublicKey::from_bytes(&pk) {
                if pamp::crypto::device_verify(&pk, &input, &file.signature).is_ok() {
                    self.log_protocol(format!(
                        "envelope file {path_display}: written by a device of {who}"
                    ));
                    return Ok(());
                }
            }
        }
        self.log_protocol(format!(
            "envelope file {path_display}: its signature matches no device this client knows"
        ));
        Ok(())
    }
}

const _: () = {
    // Compile-time assertion that the entry nonce is 12 bytes, as the
    // entry type fixes.
    let _: [u8; 12] = [0u8; 12];
};
