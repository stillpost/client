//! The LoRa bearer (LoRa draft): raw LoRa between two radios, no
//! LoRaWAN server, no discovery, no first contact.
//!
//! - **The link.** A per-link configuration agreed out of band —
//!   frequency, spreading factor, bandwidth, sync word — and a frame
//!   size, 51 to 222 bytes, taken from the LoRaWAN regional
//!   parameters. Both ends are configured the same; nothing is
//!   negotiated.
//! - **Fragmentation.** Every envelope is cut into fragments no larger
//!   than the frame: `{1: set id (16), 2: sequence, 3: total,
//!   4: bytes}`. The receiver keeps the first copy of each fragment and
//!   discards repeats, and drops the set when the retry window closes
//!   without completing it.
//! - **The duty cycle.** A transmitter may occupy the channel for only
//!   a fraction of the time: the client tracks its own airtime and
//!   refuses to transmit past the limit, without relying on radio
//!   firmware ("A client MUST track its own airtime and MUST NOT
//!   transmit when it would exceed the limit").
//! - **No first contact.** An ML-KEM-1024 ciphertext is 1568 bytes and
//!   an introduction needs a round trip a duty-cycled link serves
//!   badly, so the protocol refuses to attempt it: the session is
//!   established over a richer bearer, and LoRa takes over for short
//!   messages.
//! - **Shaping.** Minimal. Typing indicators and read state are never
//!   sent ("MUST NOT send typing indicators or read state"); the duty
//!   cycle is the time shaper.
//!
//! The radio is the [`LoraRadio`] trait; the serial-modem adapters are
//! hardware bindings. The fragmentation, duty rules and guards here
//! are the part the draft fixes, and they are what the tests run.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::client::{AccountId, Client, Error, Result, hex_encode, now_secs};

/// The smallest frame a region allows (LoRa draft, "Frame and
/// fragmentation": 51 bytes at the slowest data rates).
pub const MIN_FRAME: usize = 51;

/// The largest (222 bytes at the fastest).
pub const MAX_FRAME: usize = 222;

/// How long a fragment set may take to complete before it is dropped
/// ("the link's retry window"; -00 fixes no length, so pinned for
/// -01: half an hour, generous against a duty-cycled retransmit).
pub const RETRY_WINDOW_SECS: u64 = 1800;

/// The LoRa bearer's capabilities (LoRa draft, "Capabilities"): the
/// link's frame, a rekey every 64 messages or 30 days, shaping at the
/// minimal level.
pub fn lora_caps(frame: usize) -> pamp::BearerCapabilities {
    pamp::BearerCapabilities {
        max_frame: frame as u64,
        resume: false,
        push: false,
        rekey_messages: 64,
        shaping_level: pamp::relay::shaping_level::MINIMAL,
        rekey_days: Some(30),
    }
}

/// A raw LoRa link, as two devices agree on it out of band.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoraLink {
    /// The frame size, 51 to 222 bytes.
    pub frame: usize,
    /// The channel frequency in Hz.
    pub frequency_hz: u32,
    /// The spreading factor, 7 to 12.
    pub spreading_factor: u8,
    /// The bandwidth in Hz (125000, 250000 or 500000).
    pub bandwidth_hz: u32,
    /// The sync word.
    pub sync_word: u8,
}

impl LoraLink {
    /// A link with its configuration checked: the frame is 51 to 222
    /// bytes and the parameters are ones a radio takes.
    pub fn new(
        frame: usize,
        frequency_hz: u32,
        spreading_factor: u8,
        bandwidth_hz: u32,
        sync_word: u8,
    ) -> Result<Self> {
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame) {
            return Err(Error::Pamp(format!(
                "LoRa: the frame is {MIN_FRAME} to {MAX_FRAME} bytes, not {frame}"
            )));
        }
        if !(7..=12).contains(&spreading_factor) {
            return Err(Error::Pamp(format!(
                "LoRa: the spreading factor is 7 to 12, not {spreading_factor}"
            )));
        }
        if ![125_000u32, 250_000, 500_000].contains(&bandwidth_hz) {
            return Err(Error::Pamp(format!(
                "LoRa: the bandwidth is 125000, 250000 or 500000 Hz, not {bandwidth_hz}"
            )));
        }
        Ok(LoraLink {
            frame,
            frequency_hz,
            spreading_factor,
            bandwidth_hz,
            sync_word,
        })
    }

    /// The time on air of one uplink, in seconds: the LoRa packet time
    /// for an explicit header, CRC on, an 8-symbol preamble and coding
    /// rate 4/5, with the low-data-rate optimization the slow settings
    /// require. The estimate the duty tracker is fed; a radio that
    /// reports its own airtime overrides it.
    pub fn airtime_seconds(&self, payload: usize) -> f64 {
        let sf = self.spreading_factor as f64;
        let bw = self.bandwidth_hz as f64;
        let t_sym = (1u64 << self.spreading_factor) as f64 / bw;
        // Low-data-rate optimization: required for SF11 at 125 kHz and
        // longer symbols.
        let de = if self.spreading_factor >= 11 {
            1.0
        } else {
            0.0
        };
        // payloadSymbNb, with CRC on (16), explicit header (IH = 0),
        // coding rate 4/5 (CR = 1).
        let cr = 1.0;
        let numerator = 8.0 * payload as f64 - 4.0 * sf + 28.0 + 16.0;
        let denominator = 4.0 * (sf - 2.0 * de);
        let symbols = 8.0 + (numerator / denominator).ceil().max(0.0) * (cr + 4.0);
        let t_preamble = (8.0 + 4.25) * t_sym;
        t_preamble + symbols * t_sym
    }
}

/// A duty-cycle tracker: airtime spent in the current hour against the
/// region's limit. 1% in most of Europe, 10% in some sub-bands.
#[derive(Clone, Debug)]
pub struct DutyCycle {
    limit_fraction: f64,
    hour: u64,
    used_seconds: f64,
}

impl DutyCycle {
    /// A tracker with the limit as a fraction of time (0.01 for 1%).
    pub fn new(limit_fraction: f64) -> Self {
        DutyCycle {
            limit_fraction,
            hour: 0,
            used_seconds: 0.0,
        }
    }

    fn bucket(&mut self, now: u64) {
        let hour = now / 3600;
        if hour != self.hour {
            self.hour = hour;
            self.used_seconds = 0.0;
        }
    }

    /// Whether a transmission of `secs` may go out at `now`.
    pub fn may_transmit(&mut self, now: u64, secs: f64) -> bool {
        self.bucket(now);
        self.used_seconds + secs <= self.limit_fraction * 3600.0
    }

    /// Records a transmission of `secs` at `now`.
    pub fn record(&mut self, now: u64, secs: f64) {
        self.bucket(now);
        self.used_seconds += secs;
    }

    /// The airtime spent in the current hour.
    pub fn used_seconds(&self) -> f64 {
        self.used_seconds
    }
}

/// A radio: fragments go out through `transmit` and come in through
/// `receive`, already stripped of the link layer.
pub trait LoraRadio {
    /// Sends one encoded fragment. Returning an error drops the send.
    fn transmit(&mut self, bytes: &[u8]) -> Result<()>;
    /// The encoded fragments heard since the last call.
    fn receive(&mut self) -> Vec<Vec<u8>>;
}

/// Reassembles fragment sets: the first copy of each fragment is kept,
/// repeats are discarded, and a set that outlives the retry window is
/// dropped.
#[derive(Default)]
pub struct LoraReassembler {
    window_secs: u64,
    sets: BTreeMap<[u8; 16], Set>,
}

struct Set {
    first_seen: u64,
    total: u64,
    parts: BTreeMap<u64, Vec<u8>>,
}

impl LoraReassembler {
    /// A reassembler with the link's retry window.
    pub fn new(window_secs: u64) -> Self {
        LoraReassembler {
            window_secs,
            sets: BTreeMap::new(),
        }
    }

    /// Offers one fragment. Returns the whole envelope when the set is
    /// complete, `None` while it is not or the fragment was a repeat.
    pub fn push(&mut self, now: u64, frag: &pamp::Fragment) -> Option<Vec<u8>> {
        let set = self.sets.entry(frag.set_id).or_insert_with(|| Set {
            first_seen: now,
            total: frag.total,
            parts: BTreeMap::new(),
        });
        // Radios retransmit: the first copy is kept, repeats discarded.
        set.parts
            .entry(frag.seq)
            .or_insert_with(|| frag.body.clone());
        if set.parts.len() as u64 != set.total {
            return None;
        }
        let parts = self.sets.remove(&frag.set_id).unwrap();
        let frags: Vec<pamp::Fragment> = parts
            .parts
            .into_iter()
            .map(|(seq, body)| pamp::Fragment {
                set_id: frag.set_id,
                seq,
                total: parts.total,
                body,
            })
            .collect();
        pamp::fragment::reassemble_lora(&frags).ok()
    }

    /// Drops the sets whose retry window has closed.
    pub fn sweep(&mut self, now: u64) {
        let window = self.window_secs;
        self.sets
            .retain(|_, s| now.saturating_sub(s.first_seen) < window);
    }
}

impl Client {
    /// Sends one item to every device of an account over a LoRa link
    /// (LoRa draft). The session must exist: LoRa carries no first
    /// contact, and typing indicators and read state are never sent.
    /// Each fragment is checked against the duty cycle before it
    /// leaves. Returns how many fragments were transmitted.
    pub fn send_lora(
        &mut self,
        account: &AccountId,
        content_type: u64,
        payload: &[u8],
        link: &LoraLink,
        duty: &mut DutyCycle,
        radio: &mut dyn LoraRadio,
    ) -> Result<usize> {
        if matches!(content_type, 13 | 14) {
            return Err(Error::Pamp(
                "LoRa: typing indicators and read state never travel this bearer".into(),
            ));
        }
        let devices = self.peer_devices(account);
        // No first contact (LoRa draft, "No first contact"): the
        // session must exist before a LoRa link is useful.
        if devices.is_empty()
            || devices
                .iter()
                .all(|d| !self.sessions.contains_key(&d.key()))
        {
            return Err(Error::Pamp(
                "LoRa carries no first contact: the session with this account must be \
                 established over a richer bearer first"
                    .into(),
            ));
        }
        for device in devices {
            let content = pamp::Content {
                content_type,
                payload: payload.to_vec(),
                ttl_seconds: 0,
                thread_id: 0,
                parent_id: 0,
                parent_author: None,
            };
            let envelope = self.seal_offline(&device, content, &lora_caps(link.frame))?;
            use rand::RngCore;
            let mut set_id = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut set_id);
            let fragments = pamp::fragment::fragment_lora(&envelope.encode()?, link.frame, set_id)?;
            for frag in &fragments {
                let bytes = frag.encode()?;
                let toa = link.airtime_seconds(bytes.len());
                if !duty.may_transmit(now_secs(), toa) {
                    return Err(Error::Pamp(
                        "LoRa: the duty-cycle limit would be exceeded; the send stops here".into(),
                    ));
                }
                radio.transmit(&bytes)?;
                duty.record(now_secs(), toa);
            }
        }
        Ok(self.peer_devices(account).len())
    }

    /// Sends a text over a LoRa link.
    pub fn send_lora_text(
        &mut self,
        account: &AccountId,
        text: &str,
        link: &LoraLink,
        duty: &mut DutyCycle,
        radio: &mut dyn LoraRadio,
    ) -> Result<usize> {
        self.send_lora(account, 1, text.as_bytes(), link, duty, radio)
    }

    /// Takes the fragments a radio heard, completes their sets and
    /// opens the envelopes addressed to this device. An envelope whose
    /// mailbox token is not one of this device's is discarded unopened
    /// (LoRa draft, "Discovery"). Returns the texts that arrived, as
    /// (peer account hex, text).
    pub fn lora_receive(
        &mut self,
        reassembler: &mut LoraReassembler,
        radio: &mut dyn LoraRadio,
    ) -> Result<Vec<(String, String)>> {
        let now = now_secs();
        reassembler.sweep(now);
        let mine = self.my_offline_tokens()?;
        let mut out = Vec::new();
        for bytes in radio.receive() {
            let Ok(frag) = pamp::Fragment::decode(&bytes) else {
                continue;
            };
            let Some(envelope_bytes) = reassembler.push(now, &frag) else {
                continue;
            };
            let Ok(envelope) = pamp::Envelope::decode(&envelope_bytes) else {
                continue;
            };
            let Some((peer, _)) = mine.iter().find(|(_, t)| *t == envelope.mailbox_token) else {
                self.log_protocol(
                    "LoRa: an envelope for a mailbox this device does not hold was discarded \
                     unopened"
                        .into(),
                );
                continue;
            };
            let peer = peer.clone();
            match self.receive_offline(&peer, &envelope) {
                Ok(Some(text)) => out.push((hex_encode(&peer.account), text)),
                Ok(None) => {}
                Err(e) => self.log_protocol(format!("LoRa: an envelope would not open: {e}")),
            }
        }
        self.save()?;
        Ok(out)
    }
}

/// A loopback radio for the tests: what one side transmits, the other
/// receives.
#[derive(Clone)]
pub struct LoraLoopback {
    peers: Arc<Mutex<Vec<Arc<Mutex<Vec<Vec<u8>>>>>>>,
    me: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl LoraLoopback {
    /// Two radios that hear each other.
    pub fn pair() -> (LoraLoopback, LoraLoopback) {
        let a: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let b: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let peers = Arc::new(Mutex::new(vec![a.clone(), b.clone()]));
        (
            LoraLoopback {
                peers: peers.clone(),
                me: a,
            },
            LoraLoopback { peers, me: b },
        )
    }
}

impl LoraRadio for LoraLoopback {
    fn transmit(&mut self, bytes: &[u8]) -> Result<()> {
        let peers = self.peers.lock().unwrap();
        for p in peers.iter() {
            if !Arc::ptr_eq(p, &self.me) {
                p.lock().unwrap().push(bytes.to_vec());
            }
        }
        Ok(())
    }

    fn receive(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.me.lock().unwrap())
    }
}
