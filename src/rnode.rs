//! A LoRa radio through an RNode (open-firmware raw-LoRa modem, KISS
//! over serial): the hardware side of [`crate::lora::LoraRadio`].
//!
//! The command set is the RNode firmware's `Framing.h`: KISS frames
//! (`FEND 0xC0`, `FESC 0xDB`, `TFEND 0xDC`, `TFESC 0xDD`) whose first
//! byte is a command. Configuration sets the frequency and bandwidth
//! (4 bytes, big endian, Hz), the spreading factor, coding rate 4/5
//! (the airtime estimate of [`crate::lora::LoraLink::airtime_seconds`]
//! assumes it) and the transmit power, then turns the radio on.
//! `CMD_DATA` frames carry one LoRa packet each way.
//!
//! RNode fixes the LoRa sync word: `0x12` on SX127x radios, written as
//! `0x1424` on SX126x, which is the same private sync word. A link
//! configured with another word is refused rather than sent on a word
//! the peer would not hear.
//!
//! [`RNodeRadio`] works over anything that reads and writes bytes; with
//! the `rnode` feature, [`RNodeRadio::open`] opens a serial port.

use std::io::{ErrorKind, Read, Write};

use crate::client::{Error, Result};
use crate::lora::{LoraLink, LoraRadio};

pub const FEND: u8 = 0xC0;
pub const FESC: u8 = 0xDB;
pub const TFEND: u8 = 0xDC;
pub const TFESC: u8 = 0xDD;

pub const CMD_DATA: u8 = 0x00;
pub const CMD_FREQUENCY: u8 = 0x01;
pub const CMD_BANDWIDTH: u8 = 0x02;
pub const CMD_TXPOWER: u8 = 0x03;
pub const CMD_SF: u8 = 0x04;
pub const CMD_CR: u8 = 0x05;
pub const CMD_RADIO_STATE: u8 = 0x06;
pub const CMD_DETECT: u8 = 0x08;
pub const CMD_ERROR: u8 = 0x90;
pub const DETECT_REQ: u8 = 0x73;
pub const DETECT_RESP: u8 = 0x46;
pub const RADIO_STATE_ON: u8 = 0x01;
pub const RADIO_STATE_OFF: u8 = 0x00;

/// The sync word RNode firmware uses, as the link configuration names it.
pub const RNODE_SYNC_WORD: u8 = 0x12;

/// Coding rate 4/5, as the airtime estimate assumes.
pub const CODING_RATE: u8 = 5;

/// One KISS frame: `FEND cmd escaped-payload FEND`.
pub fn kiss_frame(cmd: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(FEND);
    out.push(cmd);
    for &b in payload {
        match b {
            FEND => out.extend_from_slice(&[FESC, TFEND]),
            FESC => out.extend_from_slice(&[FESC, TFESC]),
            _ => out.push(b),
        }
    }
    out.push(FEND);
    out
}

/// A KISS stream decoder: bytes in, `(command, payload)` frames out.
#[derive(Default)]
pub struct KissDecoder {
    in_frame: bool,
    escape: bool,
    buf: Vec<u8>,
}

impl KissDecoder {
    /// Feeds bytes; returns every frame they complete.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        for &b in bytes {
            if b == FEND {
                if self.in_frame && !self.buf.is_empty() {
                    let cmd = self.buf[0];
                    out.push((cmd, self.buf[1..].to_vec()));
                }
                self.buf.clear();
                self.in_frame = true;
                self.escape = false;
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.escape {
                self.buf.push(match b {
                    TFEND => FEND,
                    TFESC => FESC,
                    other => other,
                });
                self.escape = false;
            } else if b == FESC {
                self.escape = true;
            } else {
                self.buf.push(b);
            }
        }
        out
    }
}

/// An RNode as a [`LoraRadio`].
pub struct RNodeRadio<P: Read + Write> {
    port: P,
    decoder: KissDecoder,
    /// Packets heard, waiting for [`LoraRadio::receive`].
    heard: Vec<Vec<u8>>,
    /// The last error the modem reported, if any.
    pub last_error: Option<u8>,
}

impl<P: Read + Write> RNodeRadio<P> {
    /// Wraps a byte stream to an RNode, checks that an RNode answers
    /// (`CMD_DETECT`), configures `link` at `tx_power_dbm` and turns the
    /// radio on. The stream should time out on reads rather than block.
    pub fn configure(port: P, link: &LoraLink, tx_power_dbm: u8) -> Result<Self> {
        if link.sync_word != RNODE_SYNC_WORD {
            return Err(Error::Pamp(format!(
                "RNode: the firmware fixes the sync word at 0x{RNODE_SYNC_WORD:02x}; the link names 0x{:02x}",
                link.sync_word
            )));
        }
        let mut radio = RNodeRadio {
            port,
            decoder: KissDecoder::default(),
            heard: Vec::new(),
            last_error: None,
        };
        radio.write(&kiss_frame(CMD_DETECT, &[DETECT_REQ]))?;
        let mut detected = false;
        for _ in 0..50 {
            for (cmd, payload) in radio.pump()? {
                if cmd == CMD_DETECT && payload.first() == Some(&DETECT_RESP) {
                    detected = true;
                }
            }
            if detected {
                break;
            }
        }
        if !detected {
            return Err(Error::Transport(
                "RNode: no RNode answered on this port".into(),
            ));
        }
        radio.write(&kiss_frame(CMD_FREQUENCY, &link.frequency_hz.to_be_bytes()))?;
        radio.write(&kiss_frame(CMD_BANDWIDTH, &link.bandwidth_hz.to_be_bytes()))?;
        radio.write(&kiss_frame(CMD_TXPOWER, &[tx_power_dbm]))?;
        radio.write(&kiss_frame(CMD_SF, &[link.spreading_factor]))?;
        radio.write(&kiss_frame(CMD_CR, &[CODING_RATE]))?;
        radio.write(&kiss_frame(CMD_RADIO_STATE, &[RADIO_STATE_ON]))?;
        radio.pump()?;
        if let Some(e) = radio.last_error {
            return Err(Error::Transport(format!(
                "RNode: the modem reported error 0x{e:02x}"
            )));
        }
        Ok(radio)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.port.write_all(bytes)?;
        self.port.flush()?;
        Ok(())
    }

    /// Reads what the port has, decodes it, keeps data packets and
    /// errors, and returns the other frames.
    fn pump(&mut self) -> Result<Vec<(u8, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match self.port.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    for (cmd, payload) in self.decoder.feed(&buf[..n]) {
                        match cmd {
                            CMD_DATA => self.heard.push(payload),
                            CMD_ERROR => self.last_error = payload.first().copied(),
                            _ => out.push((cmd, payload)),
                        }
                    }
                    if n < buf.len() {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    /// Turns the radio off.
    pub fn shutdown(&mut self) -> Result<()> {
        self.write(&kiss_frame(CMD_RADIO_STATE, &[RADIO_STATE_OFF]))
    }
}

#[cfg(feature = "rnode")]
impl RNodeRadio<Box<dyn serialport::SerialPort>> {
    /// Opens an RNode on a serial port (115200 baud, as the firmware
    /// expects) and configures `link`.
    pub fn open(path: &str, link: &LoraLink, tx_power_dbm: u8) -> Result<Self> {
        let port = serialport::new(path, 115_200)
            .timeout(std::time::Duration::from_millis(50))
            .open()
            .map_err(|e| Error::Transport(format!("RNode: {path}: {e}")))?;
        Self::configure(port, link, tx_power_dbm)
    }
}

impl<P: Read + Write> LoraRadio for RNodeRadio<P> {
    fn transmit(&mut self, bytes: &[u8]) -> Result<()> {
        self.write(&kiss_frame(CMD_DATA, bytes))?;
        self.pump()?;
        match self.last_error.take() {
            Some(e) => Err(Error::Transport(format!(
                "RNode: the modem refused the packet (error 0x{e:02x})"
            ))),
            None => Ok(()),
        }
    }

    fn receive(&mut self) -> Vec<Vec<u8>> {
        let _ = self.pump();
        std::mem::take(&mut self.heard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    #[test]
    fn kiss_escapes_and_decodes() {
        let payload = vec![0x01, FEND, 0x02, FESC, 0x03];
        let frame = kiss_frame(CMD_DATA, &payload);
        assert_eq!(frame.iter().filter(|b| **b == FEND).count(), 2);
        let mut d = KissDecoder::default();
        // Split anywhere: the decoder is a stream.
        let (a, b) = frame.split_at(4);
        let mut got = d.feed(a);
        got.extend(d.feed(b));
        assert_eq!(got, vec![(CMD_DATA, payload)]);
    }

    /// A pretend RNode on one end of a pretend air: it answers detect,
    /// records configuration, and puts every packet it is given on the
    /// air, where the other RNode hears it.
    struct FakeRNode {
        decoder: KissDecoder,
        to_host: VecDeque<u8>,
        air_out: Arc<Mutex<VecDeque<Vec<u8>>>>,
        air_in: Arc<Mutex<VecDeque<Vec<u8>>>>,
        config: Vec<(u8, Vec<u8>)>,
    }

    impl Write for FakeRNode {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            for (cmd, payload) in self.decoder.feed(buf) {
                match cmd {
                    CMD_DETECT => self.to_host.extend(kiss_frame(CMD_DETECT, &[DETECT_RESP])),
                    CMD_DATA => self.air_out.lock().unwrap().push_back(payload),
                    _ => self.config.push((cmd, payload)),
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for FakeRNode {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            while let Some(p) = self.air_in.lock().unwrap().pop_front() {
                self.to_host.extend(kiss_frame(CMD_DATA, &p));
            }
            if self.to_host.is_empty() {
                return Err(std::io::Error::new(ErrorKind::TimedOut, "no data"));
            }
            let n = buf.len().min(self.to_host.len());
            for (i, b) in self.to_host.drain(..n).enumerate() {
                buf[i] = b;
            }
            Ok(n)
        }
    }

    fn air_pair() -> (FakeRNode, FakeRNode) {
        let ab = Arc::new(Mutex::new(VecDeque::new()));
        let ba = Arc::new(Mutex::new(VecDeque::new()));
        let mk = |o: &Arc<Mutex<VecDeque<Vec<u8>>>>, i: &Arc<Mutex<VecDeque<Vec<u8>>>>| FakeRNode {
            decoder: KissDecoder::default(),
            to_host: VecDeque::new(),
            air_out: o.clone(),
            air_in: i.clone(),
            config: Vec::new(),
        };
        (mk(&ab, &ba), mk(&ba, &ab))
    }

    #[test]
    fn two_rnodes_carry_packets_and_refuse_a_foreign_sync_word() {
        let link = LoraLink::new(222, 868_100_000, 9, 125_000, RNODE_SYNC_WORD).unwrap();
        let (a, b) = air_pair();
        let mut ra = RNodeRadio::configure(a, &link, 14).unwrap();
        let mut rb = RNodeRadio::configure(b, &link, 14).unwrap();
        // The configuration went out in the firmware's encoding.
        let cfg = &ra.port.config;
        assert!(cfg.contains(&(CMD_FREQUENCY, 868_100_000u32.to_be_bytes().to_vec())));
        assert!(cfg.contains(&(CMD_BANDWIDTH, 125_000u32.to_be_bytes().to_vec())));
        assert!(cfg.contains(&(CMD_SF, vec![9])));
        assert!(cfg.contains(&(CMD_CR, vec![CODING_RATE])));
        assert!(cfg.contains(&(CMD_RADIO_STATE, vec![RADIO_STATE_ON])));
        // A packet with bytes that need escaping crosses intact.
        let packet = vec![FEND, 1, FESC, 2, TFEND, TFESC];
        ra.transmit(&packet).unwrap();
        assert_eq!(rb.receive(), vec![packet]);
        // Another sync word is refused before anything is sent.
        let other = LoraLink::new(222, 868_100_000, 9, 125_000, 0x34).unwrap();
        let (c, _) = air_pair();
        assert!(RNodeRadio::configure(c, &other, 14).is_err());
    }
}
