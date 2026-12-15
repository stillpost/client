//! An account's devices after pairing (core draft, "Lease" and
//! "Revocation"; devices draft, "Device lifecycle" and "Sync blob").
//!
//! - **Revocation**, two distinct flavours. *Retired*: the device leaves
//!   the roster, the homes stop honouring its capability, rooms drop its
//!   leaf, the sync secret rotates away from it. *Compromised*: all of
//!   that, plus a signed remote-wipe request delivered to it and a
//!   forced rekey of every contact session.
//! - **Leases**: a current device renews another's lease by a roster
//!   update (never its own); a device is warned seven days before its
//!   lease ends.
//! - **Sync blob**: stored as an ordinary envelope at both homes under
//!   the sync token, sealed under the sync key, versioned and signed by
//!   a current roster device; a device accepts only a newer version, so a
//!   home serving an old blob is detected (SYNC-1).
//!
//! Pinned for -01 where -00 is silent: the `sync-key-rotation` record is
//! content type 23 and a revocation is delivered as content type 24 (see
//! `pamp::content::content_type`); the sync mailbox's capabilities are
//! `HKDF-Expand(HKDF-Extract("", sync-secret), "pamp/sync-read/1" |
//! "pamp/sync-deposit/1", 32)`, as the sync token is derived, so every
//! device holding the secret can read and write it.

use pamp::cbor::{MapReader, Value, decode, encode};
use sha2::{Digest, Sha512};

use crate::client::{
    Client, Error, PeerDevice, Result, RootAuthority, hex_decode, hex_encode, now_secs,
};
use crate::transport::{HttpTransport, Transport};

const LEASE_SECS: u64 = 30 * 86_400;
const LEASE_WARNING_SECS: u64 = 7 * 86_400;

fn h32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha512::digest(b)[..32]);
    out
}

fn rotation_input(counter: u64, secret: &[u8; 32]) -> Vec<u8> {
    let mut m = b"pamp/sync-rotate/1".to_vec();
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(&h32(secret));
    m
}

impl Client {
    /// This account's other devices as roster entries.
    pub fn own_device_entries(&self) -> Result<Vec<pamp::DeviceEntry>> {
        self.own_devices
            .iter()
            .map(|h| Ok(pamp::DeviceEntry::from_value(&decode(&hex_decode(h)?)?)?))
            .collect()
    }

    fn set_own_device_entries(&mut self, entries: &[pamp::DeviceEntry]) -> Result<()> {
        self.own_devices = entries
            .iter()
            .map(|e| Ok(hex_encode(&encode(&e.to_value())?)))
            .collect::<Result<_>>()?;
        self.save()
    }

    /// Republishes this account's record over its current homes, root-
    /// or device-signed.
    fn republish(
        &mut self,
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<()> {
        let current = self.my_locator_record()?;
        match authority {
            Some(a) => {
                self.locator_with_homes(a, current.version + 1, current.homes.clone())?;
            }
            None => {
                self.locator_by_device(current.version + 1, current.homes.clone())?;
            }
        }
        self.publish_locator(transport)?;
        Ok(())
    }

    /// Removes another device of this account. `compromised` chooses the
    /// flavour (the two are kept distinct, core draft, "Revocation"). A
    /// signed revocation, and for a compromised device its remote-wipe
    /// request, needs the root authority; without it the roster update
    /// still removes the device (device-signed under the signer rules).
    pub fn remove_device(
        &mut self,
        device: &[u8; 16],
        compromised: bool,
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<()> {
        if *device == self.identity.device_bytes()? {
            return Err(Error::Crypto("a device does not revoke itself".into()));
        }
        let me = self.account_id()?;
        let mut entries = self.own_device_entries()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.device_id == *device)
            .ok_or_else(|| Error::NotFound("no such device in this account".into()))?;
        entry.status = if compromised {
            pamp::identity::device_status::REVOKED
        } else {
            pamp::identity::device_status::RETIRED
        };
        // The revocation statement goes to every device of the account,
        // the revoked one included (for a compromised device, the signed
        // remote-wipe request).
        if let Some(a) = authority {
            let flavour = if compromised {
                pamp::identity::revocation_flavour::COMPROMISED
            } else {
                pamp::identity::revocation_flavour::RETIRED
            };
            let version = self.my_locator_record()?.roster.version + 1;
            let rev = self.revoke(a, *device, flavour, version)?;
            let bytes = rev.encode()?;
            for d in self.peer_devices(&me) {
                if let Ok(cap) = self.peer_device_capability(&d) {
                    let _ = self.send_with_device(&d, 24, &bytes, 0, transport, &cap);
                }
            }
        }
        self.set_own_device_entries(&entries)?;
        self.republish(authority, transport)?;
        // The homes stop honouring its device capability.
        if let Some(hash) = self.own_device_caps.get(&hex_encode(device)).cloned() {
            let hash: [u8; 32] = hex_decode(&hash)?
                .try_into()
                .map_err(|_| Error::Crypto("capability hash size".into()))?;
            let dev = self.device_capability()?;
            for home in self.homes().to_vec() {
                let _ = HttpTransport::new(home).capability_revoke(&hash, &dev);
            }
        }
        // Rooms drop its leaf.
        for room in self.room_ids() {
            let _ = self.room_remove_device(&room, device);
        }
        // Its session with this device ends.
        self.sessions.remove(&PeerDevice::new(me, *device).key());
        // The sync secret rotates away from it.
        self.rotate_sync_secret(transport)?;
        // Compromised: every contact session is rekeyed now.
        if compromised {
            self.force_rekey_all(transport)?;
        }
        self.save()
    }

    /// After recovering from the phrase (architecture draft, "Backup and
    /// migration": a restored device issues itself a roster and MUST also
    /// revoke the device that was lost): finds the account's record in
    /// the first home's log, marks every other active device revoked as
    /// compromised, and publishes a root-signed record with this device's
    /// intro key, a new contact token and new intro mailboxes (the lost
    /// device holds the old ones). The record's homes are kept and added
    /// to this client. Returns how many devices were revoked; 0 when the
    /// log holds no record for the account.
    pub fn recover_account(
        &mut self,
        authority: &RootAuthority,
        transport: &dyn Transport,
    ) -> Result<usize> {
        use rand::RngCore;
        let Some(old) = self.lookup_own(transport)? else {
            return Ok(0);
        };
        let me = self.identity.device_bytes()?;
        let mut lost = 0;
        let others: Vec<pamp::DeviceEntry> = old
            .roster
            .devices
            .iter()
            .filter(|d| d.device_id != me)
            .cloned()
            .map(|mut d| {
                if d.status == pamp::identity::device_status::ACTIVE {
                    d.status = pamp::identity::device_status::REVOKED;
                    lost += 1;
                }
                d
            })
            .collect();
        self.set_own_device_entries(&others)?;
        let mut homes = old.homes.clone();
        for h in homes.iter_mut() {
            rand::rngs::OsRng.fill_bytes(&mut h.intro_mailbox_token);
            if !self.homes().contains(&h.url) {
                self.add_home(&h.url)?;
            }
        }
        self.my_locator = None;
        self.intro_secret = None;
        self.locator_with_homes(authority, old.version + 1, homes)?;
        self.register_intro_mailbox(transport)?;
        self.publish_locator(transport)?;
        self.notices.push(format!(
            "recovered: {lost} earlier device(s) revoked; contacts must use your new contact code"
        ));
        self.save()?;
        Ok(lost)
    }

    /// Forces a rekey on every session with a contact (core draft,
    /// "Revocation": a compromised device's account rekeys them all).
    pub fn force_rekey_all(&mut self, transport: &dyn Transport) -> Result<usize> {
        let me = self.account_id()?;
        let cadence = self.bearer_capabilities().rekey_messages;
        let targets: Vec<PeerDevice> = self
            .sessions
            .keys()
            .filter_map(|k| PeerDevice::from_key(k).ok())
            .filter(|d| d.account != me)
            .collect();
        for d in &targets {
            if let Some(s) = self.sessions.get_mut(&d.key()) {
                s.msgs_since_rekey = cadence;
            }
        }
        let stopped = encode(&Value::Map(vec![(Value::Uint(1), Value::Bool(false))]))?;
        let mut n = 0;
        for d in targets {
            if let Ok(cap) = self.peer_device_capability(&d) {
                if self
                    .send_with_device(&d, 13, &stopped, 0, transport, &cap)
                    .is_ok()
                {
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Renews another device's lease for 30 days by a roster update
    /// (devices draft, "Renewal": the root key is not needed, and a
    /// device cannot renew its own lease).
    pub fn renew_device(
        &mut self,
        device: &[u8; 16],
        authority: Option<&RootAuthority>,
        transport: &dyn Transport,
    ) -> Result<()> {
        if *device == self.identity.device_bytes()? {
            return Err(Error::Crypto(
                "a device cannot renew its own lease; another device renews it".into(),
            ));
        }
        let mut entries = self.own_device_entries()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.device_id == *device)
            .ok_or_else(|| Error::NotFound("no such device in this account".into()))?;
        let now = now_secs();
        entry.lease_start = now;
        entry.lease_end = now + LEASE_SECS;
        self.set_own_device_entries(&entries)?;
        self.republish(authority, transport)
    }

    /// A warning when this device's lease ends within seven days (devices
    /// draft, "Lease"), or has ended.
    pub fn lease_warning(&self) -> Option<String> {
        let record = self.my_locator_record().ok()?;
        let me = self.identity.device_bytes().ok()?;
        let entry = record.roster.devices.iter().find(|d| d.device_id == me)?;
        if entry.lease_end == 0 {
            return None;
        }
        let now = now_secs();
        if now >= entry.lease_end {
            Some("this device's lease has ended: another device must renew it".into())
        } else if entry.lease_end - now <= LEASE_WARNING_SECS {
            Some(format!(
                "this device's lease ends in {} day(s): renew it from another device",
                (entry.lease_end - now).div_ceil(86_400)
            ))
        } else {
            None
        }
    }

    /// Picks a new sync secret and sends it to every remaining device of
    /// the account in a signed `sync-key-rotation` record (content type
    /// 23), over each own-device session (devices draft, "Encryption").
    pub fn rotate_sync_secret(&mut self, transport: &dyn Transport) -> Result<()> {
        use rand::RngCore;
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        self.sync_rotation += 1;
        let counter = self.sync_rotation;
        self.sync_secret = Some(hex_encode(&secret));
        self.last_sync_version = 0;
        self.save()?;
        let sig = pamp::crypto::device_sign(
            &self.identity.device_sig_secret()?,
            &rotation_input(counter, &secret),
        );
        let item = encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(secret.to_vec())),
            (Value::Uint(2), Value::Uint(counter)),
            (Value::Uint(3), Value::Bytes(sig)),
        ]))?;
        let me = self.account_id()?;
        for d in self.peer_devices(&me) {
            if let Ok(cap) = self.peer_device_capability(&d) {
                let _ = self.send_with_device(&d, 23, &item, 0, transport, &cap);
            }
        }
        Ok(())
    }

    /// Handles a device-control item from one of this account's devices
    /// (content types 23 and 24). Anything from another account, or that
    /// does not verify, is logged and ignored.
    pub(crate) fn take_device_control(
        &mut self,
        from: &PeerDevice,
        content_type: u64,
        payload: &[u8],
    ) {
        let Ok(me) = self.account_id() else { return };
        if from.account != me {
            self.protocol_log_push(format!(
                "ignored a device-control item from another account ({})",
                from.key()
            ));
            return;
        }
        let outcome = match content_type {
            23 => self.take_sync_rotation(from, payload),
            24 => self.take_revocation(payload),
            _ => Ok(()),
        };
        if let Err(e) = outcome {
            self.protocol_log_push(format!("dropped a device-control item: {e}"));
        }
    }

    fn take_sync_rotation(&mut self, from: &PeerDevice, payload: &[u8]) -> Result<()> {
        let v = decode(payload)?;
        let mut r = MapReader::new(&v, "sync-key-rotation")?;
        let secret: [u8; 32] = r.fixed(1)?;
        let counter = r.uint(2)?;
        let sig = r.bytes(3)?.to_vec();
        r.finish()?;
        // Signed by a current roster device: the sender's entry.
        let entry = self
            .my_locator_record()?
            .roster
            .devices
            .into_iter()
            .find(|d| {
                d.device_id == from.device && d.status == pamp::identity::device_status::ACTIVE
            })
            .ok_or_else(|| Error::Crypto("the rotating device is not current".into()))?;
        let pk = pamp::crypto::DeviceSigPublicKey::from_bytes(&entry.sig_pk)?;
        pamp::crypto::device_verify(&pk, &rotation_input(counter, &secret), &sig)
            .map_err(|_| Error::Crypto("the sync-key rotation does not verify".into()))?;
        if counter <= self.sync_rotation {
            return Ok(());
        }
        self.sync_rotation = counter;
        self.sync_secret = Some(hex_encode(&secret));
        self.last_sync_version = 0;
        self.save()
    }

    fn take_revocation(&mut self, payload: &[u8]) -> Result<()> {
        let rev = pamp::Revocation::decode(payload)?;
        let root = self.identity.root_public()?;
        Client::verify_revocation(&rev, &root)?;
        if rev.account_id != self.account_id()? {
            return Err(Error::Crypto("a revocation for another account".into()));
        }
        if rev.device_id == self.identity.device_bytes()? {
            // This device is revoked. A compromised one honours the wipe
            // request; the protocol does not promise it executes.
            if rev.remote_wipe {
                self.sessions.clear();
                self.messages.clear();
                self.contacts.clear();
                self.room_states.clear();
                self.contact_packs.clear();
                self.outbox.clear();
                self.notices
                    .push("this device was revoked as compromised: its data is wiped".into());
            } else {
                self.notices
                    .push("this device was retired from the account".into());
            }
            self.revoked = true;
            return self.save();
        }
        let me = self.account_id()?;
        self.sessions
            .remove(&PeerDevice::new(me, rev.device_id).key());
        let mut entries = self.own_device_entries()?;
        for e in entries.iter_mut() {
            if e.device_id == rev.device_id {
                e.status = if rev.flavour == pamp::identity::revocation_flavour::COMPROMISED {
                    pamp::identity::device_status::REVOKED
                } else {
                    pamp::identity::device_status::RETIRED
                };
            }
        }
        self.set_own_device_entries(&entries)
    }

    fn sync_caps(secret: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let prk = pamp::hkdf_extract(b"", secret);
        let mut read = [0u8; 32];
        pamp::hkdf_expand(&prk, b"pamp/sync-read/1", &mut read);
        let mut deposit = [0u8; 32];
        pamp::hkdf_expand(&prk, b"pamp/sync-deposit/1", &mut deposit);
        (read, deposit)
    }

    /// Stores this device's sync blob at the account's first two homes
    /// (devices draft, "Storage"), one version above the newest seen.
    /// An account with no conversation has no blob to store yet (a -00
    /// defect: the payload needs one); that is `Ok(false)`.
    pub fn push_sync(&mut self) -> Result<bool> {
        let secret = self.sync_secret()?;
        let payload = self.sync_payload();
        if payload.check_shape().is_err() {
            return Ok(false);
        }
        let version = self.last_sync_version + 1;
        let blob = pamp::SyncBlob::seal(
            &payload,
            version,
            &secret,
            &self.identity.device_sig_secret()?,
        )?;
        let body = blob.encode()?;
        let (read, deposit) = Self::sync_caps(&secret);
        let read_hash = h32(&read);
        let deposit_hash = h32(&deposit);
        let mut stored = false;
        for home in self.homes().iter().take(2).cloned().collect::<Vec<_>>() {
            let t = HttpTransport::new(home);
            let Ok(key) = t.home_key() else { continue };
            let token = pamp::sync::sync_token(&secret, &h32(&key), 0);
            // The mailbox is created by the first device to claim it,
            // under the read capability every device derives.
            let _ = t.capability_issue(&token, 2, 0, &read_hash, &read);
            let _ = t.capability_issue(&token, 1, 0, &deposit_hash, &read);
            let size_class = crate::client::BUCKETS
                .iter()
                .position(|b| *b >= body.len())
                .ok_or_else(|| Error::Pamp("the sync blob does not fit class 6".into()))?
                as u64;
            let req = pamp::DepositRequest {
                mailbox_token: token,
                capability: None,
                envelope: pamp::Envelope {
                    mailbox_token: token,
                    size_class,
                    time_class: 0,
                    body: body.clone(),
                },
            };
            if t.deposit(&req, &deposit).is_ok() {
                stored = true;
            }
        }
        if stored {
            self.last_sync_version = version;
            self.save()?;
        }
        Ok(stored)
    }

    /// Fetches the sync blob from the account's homes and takes the newest
    /// one that verifies against a current roster device and is newer
    /// than any seen (devices draft, "Rollback detection"). Its ack log is
    /// merged into this device's. Returns the version taken, if any; a
    /// home serving only older blobs than seen raises a notice.
    pub fn pull_sync(&mut self) -> Result<Option<u64>> {
        let secret = self.sync_secret()?;
        let (read, _) = Self::sync_caps(&secret);
        let record = self.my_locator_record()?;
        let signers: Vec<pamp::crypto::DeviceSigPublicKey> = record
            .roster
            .devices
            .iter()
            .filter(|d| d.status == pamp::identity::device_status::ACTIVE)
            .filter_map(|d| pamp::crypto::DeviceSigPublicKey::from_bytes(&d.sig_pk).ok())
            .collect();
        let mut best: Option<(u64, pamp::SyncPayload)> = None;
        let mut newest_served = 0u64;
        for home in self.homes().iter().take(2).cloned().collect::<Vec<_>>() {
            let t = HttpTransport::new(home);
            let Ok(key) = t.home_key() else { continue };
            let token = pamp::sync::sync_token(&secret, &h32(&key), 0);
            let Ok(resp) = t.fetch(
                &pamp::FetchRequest {
                    mailbox_token: token,
                    capability: None,
                    from_counter: 0,
                },
                &read,
            ) else {
                continue;
            };
            for f in resp.envelopes {
                let Ok(blob) = pamp::SyncBlob::decode(&f.envelope.body) else {
                    continue;
                };
                for pk in &signers {
                    if let Ok(p) = blob.open(&secret, pk, None) {
                        newest_served = newest_served.max(blob.version);
                        if blob.version > self.last_sync_version
                            && best.as_ref().is_none_or(|(v, _)| blob.version > *v)
                        {
                            best = Some((blob.version, p));
                        }
                        break;
                    }
                }
            }
        }
        let Some((version, payload)) = best else {
            if newest_served > 0 && newest_served < self.last_sync_version {
                self.notices.push(
                    "a home served an older sync blob than this device has seen (rollback)".into(),
                );
            }
            return Ok(None);
        };
        for e in payload.ack_log {
            if !self.ack_log.contains(&e) {
                self.ack_log.push(e);
            }
        }
        // Settings: this account's BLE secret travels in the sync blob
        // (BLE draft, "Discovery"; `{1: secret}`, pinned for -01).
        if !payload.settings.is_empty() {
            let secret = (|| {
                let v = pamp::cbor::decode(&payload.settings).ok()?;
                let mut r = pamp::cbor::MapReader::new(&v, "sync settings").ok()?;
                let secret: [u8; 32] = r.fixed(1).ok()?;
                r.finish().ok()?;
                Some(secret)
            })();
            if let Some(secret) = secret {
                self.ble_secret = Some(hex_encode(&secret));
            }
        }
        self.last_sync_version = version;
        self.save()?;
        Ok(Some(version))
    }
}
