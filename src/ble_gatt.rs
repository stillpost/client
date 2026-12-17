//! The serving side of the BLE bearer (BLE draft, "Connection"), apart
//! from any platform: what the three GATT characteristics do with bytes.
//! A CoreBluetooth or BlueZ binding drives this and nothing else.
//!
//! The service has three characteristics:
//!
//! - **deposit** (write): the peer's envelope chunks. They carry no
//!   header, and are appended until the bytes form one complete CBOR item
//!   (the draft's frame rule), which is then taken out.
//! - **fetch** (notify): this side's envelopes for the peer, cut into
//!   182-byte frames and notified in order.
//! - **ack** (write and notify): the peer's 33-byte acknowledgements in
//!   (a status byte and SHA-512/32 of the envelope), and this side's out.
//!   The write is pinned for -01: -00 defines the characteristic as
//!   notify only, which leaves a central no way to acknowledge.

use std::collections::VecDeque;

use crate::ble::FRAME;

/// The three characteristics' state on one link.
#[derive(Default)]
pub struct GattServer {
    deposit_rx: Vec<u8>,
    fetch_tx: VecDeque<Vec<u8>>,
    ack_rx: VecDeque<Vec<u8>>,
    ack_tx: VecDeque<Vec<u8>>,
}

impl GattServer {
    /// A write to the deposit characteristic. Returns the whole envelope
    /// when the chunks so far form one complete CBOR item, keeping
    /// nothing back; a partial one waits in the buffer.
    pub fn deposit_write(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        self.deposit_rx.extend_from_slice(chunk);
        if crate::protocol::Envelope::decode(&self.deposit_rx).is_err() {
            return None;
        }
        Some(std::mem::take(&mut self.deposit_rx))
    }

    /// Drops a partial envelope: a connection that dropped loses it, and
    /// the sender sends it again whole (BLE draft, "Frame and MTU").
    pub fn drop_partial(&mut self) {
        self.deposit_rx.clear();
    }

    /// How much of an envelope is waiting for its remaining chunks.
    pub fn partial_len(&self) -> usize {
        self.deposit_rx.len()
    }

    /// Queues one envelope for the peer on the fetch characteristic,
    /// cut into frames of at most [`FRAME`] bytes.
    pub fn queue_fetch(&mut self, envelope: &[u8]) {
        for chunk in envelope.chunks(FRAME) {
            self.fetch_tx.push_back(chunk.to_vec());
        }
    }

    /// The next fetch notification, if any.
    pub fn fetch_notification(&mut self) -> Option<Vec<u8>> {
        self.fetch_tx.pop_front()
    }

    /// A write to the ack characteristic: the peer's acknowledgement,
    /// parsed when it is the 33 bytes the draft fixes.
    pub fn ack_write(&mut self, bytes: &[u8]) -> Option<(u8, [u8; 32])> {
        self.ack_rx.push_back(bytes.to_vec());
        if bytes.len() != 33 {
            return None;
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[1..]);
        Some((bytes[0], digest))
    }

    /// Queues this side's acknowledgement for notification.
    pub fn queue_ack(&mut self, status: u8, digest: &[u8; 32]) {
        let mut ack = vec![status];
        ack.extend_from_slice(digest);
        self.ack_tx.push_back(ack);
    }

    /// The next ack notification, if any.
    pub fn ack_notification(&mut self) -> Option<Vec<u8>> {
        self.ack_tx.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(text: &str) -> Vec<u8> {
        crate::protocol::Envelope {
            mailbox_token: [7u8; 32],
            size_class: 0,
            time_class: 0,
            body: text.as_bytes().to_vec(),
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn chunks_reassemble_into_one_envelope() {
        let env = envelope("hello over ble");
        let chunks: Vec<&[u8]> = env.chunks(10).collect();
        assert!(chunks.len() > 3);
        let mut s = GattServer::default();
        for c in &chunks[..chunks.len() - 1] {
            assert_eq!(s.deposit_write(c), None, "a partial envelope waits");
        }
        assert_eq!(s.deposit_write(chunks[chunks.len() - 1]), Some(env));
        assert_eq!(s.partial_len(), 0, "the buffer is empty after a whole one");
        // A dropped connection loses the partial envelope, nothing else.
        let env2 = envelope("again");
        s.deposit_write(&env2[..5]);
        assert!(s.partial_len() > 0);
        s.drop_partial();
        assert_eq!(s.partial_len(), 0);
        assert_eq!(s.deposit_write(&env2), Some(env2));
    }

    #[test]
    fn fetch_queues_frames_and_acks_round_trip() {
        let mut s = GattServer::default();
        let env = envelope(&"x".repeat(400));
        s.queue_fetch(&env);
        let mut got = Vec::new();
        while let Some(f) = s.fetch_notification() {
            assert!(
                f.len() <= FRAME,
                "every frame is within the 182-byte budget"
            );
            got.extend_from_slice(&f);
        }
        assert_eq!(got, env, "the frames are the envelope, whole");
        assert!(s.fetch_notification().is_none());
        // An ack goes out as 33 bytes, and one comes in.
        let digest = [9u8; 32];
        s.queue_ack(0, &digest);
        let ack = s.ack_notification().unwrap();
        assert_eq!(ack.len(), 33);
        assert_eq!(s.ack_write(&ack), Some((0, digest)));
        // A short ack is not an ack.
        assert_eq!(s.ack_write(&[0u8; 10]), None);
    }
}
