//! The call engine: one leg of one call (§16.7). A WebRTC peer
//! connection whose audio payloads are SFrame ciphertext under this
//! device's KID — never plaintext, never sent before the keys arrive.
//! Signalling stays with the caller: it seals and opens CALL_SIGNAL
//! envelopes through the protocol core and hands the resulting SDP in
//! and out of here.
//!
//! Wire rules mirrored from the web client's media worker: the SFrame
//! counter starts at zero and advances once per outgoing frame under
//! one KID; AEAD additional data is the header alone; a frame that
//! fails to decrypt is dropped, never rendered; the peer's KID only is
//! held for receiving.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opus::{Application, Channels, Decoder, Encoder};
use webrtc::api::APIBuilder;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::ice_transport::ice_server::RTCIceServer;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::rtp_transceiver::rtp_codec::RTCRtpCodecCapability;
use webrtc::track::track_local::track_local_static_sample::TrackLocalStaticSample;

use crate::sframe::{self, SFrameKey};

const SAMPLE_RATE: u32 = 48_000;
const FRAME_MS: u64 = 20;
const FRAME_SAMPLES: usize = (SAMPLE_RATE / 1000) as usize * FRAME_MS as usize; // 960
const OPUS_BITRATE: i32 = 32_000;

/// Connection states the native UI needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallState {
    New,
    Connecting,
    Connected,
    Failed,
    Closed,
}

impl From<RTCPeerConnectionState> for CallState {
    fn from(s: RTCPeerConnectionState) -> Self {
        match s {
            RTCPeerConnectionState::Unspecified => CallState::New,
            RTCPeerConnectionState::New => CallState::New,
            RTCPeerConnectionState::Connecting => CallState::Connecting,
            RTCPeerConnectionState::Connected => CallState::Connected,
            RTCPeerConnectionState::Disconnected => CallState::Connecting,
            RTCPeerConnectionState::Failed => CallState::Failed,
            RTCPeerConnectionState::Closed => CallState::Closed,
        }
    }
}

struct Keys {
    send: Option<SFrameKey>,
    recv: HashMap<u64, SFrameKey>,
}

struct Shared {
    pc: Arc<RTCPeerConnection>,
    track: Arc<TrackLocalStaticSample>,
    /// Microphone PCM (mono, 48 kHz, i16) waiting to be framed.
    mic: Mutex<Vec<i16>>,
    /// Decoded peer PCM the native client drains.
    speaker: Mutex<Vec<i16>>,
    keys: Mutex<Keys>,
    ctr: AtomicU64,
    /// Set when the peer connection is gone; the pacer stops.
    closed: AtomicU64,
}

impl Shared {
    fn encrypt_frame(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys.lock().ok()?;
        let key = keys.send.clone()?;
        let ctr = self.ctr.fetch_add(1, Ordering::SeqCst);
        sframe::encrypt(&key, ctr, payload, &[]).ok()
    }

    fn decrypt_frame(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys.lock().ok()?;
        sframe::decrypt(
            &keys
                .recv
                .values()
                .map(|k| (k.kid, k.clone()))
                .collect::<Vec<_>>(),
            payload,
            &[],
        )
        .ok()
        .map(|(_, _, pt)| pt)
    }
}

/// One leg. Cloneable; the C layer holds it in a registry by id.
#[derive(Clone)]
pub struct CallEngine {
    sh: Arc<Shared>,
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("call: runtime")
    })
}

fn ice_servers(json: &str) -> Vec<RTCIceServer> {
    // [{urls: [..], username, credential}] — the relay's ICE_SERVERS shape,
    // passed through from the native client.
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return vec![];
    };
    let Some(list) = v.as_array() else {
        return vec![];
    };
    list.iter()
        .filter_map(|s| {
            let urls = match s.get("urls")? {
                serde_json::Value::String(u) => vec![u.clone()],
                serde_json::Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect(),
                _ => return None,
            };
            Some(RTCIceServer {
                urls,
                username: s
                    .get("username")
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string(),
                credential: s
                    .get("credential")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect()
}

impl CallEngine {
    /// A leg with an opus sendrecv audio transceiver. `ice` is the
    /// relay's ICE_SERVERS body (STUN/TURN); empty means host candidates
    /// only, which is fine on one machine.
    pub fn new(ice_json: &str) -> Result<Self, String> {
        runtime().block_on(async {
            let mut media = MediaEngine::default();
            media.register_default_codecs().map_err(|e| e.to_string())?;
            let mut settings = SettingEngine::default();
            // The relay's TURN only ever carries ciphertext (§16.7): nothing
            // to exempt. Leave defaults; the ICE servers carry the topology.
            let _ = &mut settings;
            let api = APIBuilder::new()
                .with_media_engine(media)
                .with_setting_engine(settings)
                .build();
            let config = RTCConfiguration {
                ice_servers: ice_servers(ice_json),
                ..Default::default()
            };
            let pc: Arc<RTCPeerConnection> = Arc::new(
                api.new_peer_connection(config)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let track = Arc::new(TrackLocalStaticSample::new(
                RTCRtpCodecCapability {
                    mime_type: "audio/opus".into(),
                    ..Default::default()
                },
                "sp-audio".into(),
                "stillpost".into(),
            ));
            pc.add_track(track.clone())
                .await
                .map_err(|e| e.to_string())?;

            let sh = Arc::new(Shared {
                pc: pc.clone(),
                track: track.clone(),
                mic: Mutex::new(Vec::new()),
                speaker: Mutex::new(Vec::new()),
                keys: Mutex::new(Keys {
                    send: None,
                    recv: HashMap::new(),
                }),
                ctr: AtomicU64::new(0),
                closed: AtomicU64::new(0),
            });

            // Incoming: RTP payload is SFrame ciphertext (header ‖ AEAD);
            // decrypt, decode, hand PCM to the native client. A frame that
            // fails is dropped, never rendered (§16.7).
            let in_sh = sh.clone();
            pc.on_track(Box::new(move |remote, _, _| {
                let sh = in_sh.clone();
                Box::pin(async move {
                    tokio::spawn(async move {
                        let mut decoder = match Decoder::new(SAMPLE_RATE, Channels::Mono) {
                            Ok(d) => d,
                            Err(_) => return,
                        };
                        loop {
                            let (packet, _) = match remote.read_rtp().await {
                                Ok(p) => p,
                                Err(_) => return,
                            };
                            if sh.closed.load(Ordering::SeqCst) == 1 {
                                return;
                            }
                            let Some(pt) = sh.decrypt_frame(&packet.payload) else {
                                continue;
                            };
                            let mut pcm = vec![0i16; FRAME_SAMPLES * 4];
                            match decoder.decode(&pt, &mut pcm, false) {
                                Ok(count) if count > 0 => {
                                    if let Ok(mut sp) = sh.speaker.lock() {
                                        sp.extend_from_slice(&pcm[..count]);
                                        // Bound: never let a stalled player
                                        // balloon memory (two seconds).
                                        if sp.len() > SAMPLE_RATE as usize * 2 {
                                            let drop = sp.len() - SAMPLE_RATE as usize * 2;
                                            sp.drain(..drop);
                                        }
                                    }
                                }
                                _ => continue,
                            }
                        }
                    });
                })
            }));

            pc.on_peer_connection_state_change(Box::new(move |_: RTCPeerConnectionState| {
                Box::pin(async move {})
            }));

            // The pacer: frames the microphone at 20 ms, encodes opus,
            // SFrame-encrypts, and hands the ciphertext to the track. No
            // key yet means the frame is dropped, never sent in the clear.
            let pace_sh = sh.clone();
            runtime().spawn(async move {
                let mut encoder = match Encoder::new(SAMPLE_RATE, Channels::Mono, Application::Voip)
                {
                    Ok(e) => e,
                    Err(_) => return,
                };
                let _ = encoder.set_bitrate(opus::Bitrate::Bits(OPUS_BITRATE));
                let mut tick = tokio::time::interval(Duration::from_millis(FRAME_MS));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await; // the first fires immediately
                loop {
                    tick.tick().await;
                    if pace_sh.closed.load(Ordering::SeqCst) == 1 {
                        return;
                    }
                    let frame: Vec<i16> = {
                        let mut mic = match pace_sh.mic.lock() {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        if mic.len() < FRAME_SAMPLES {
                            continue;
                        }
                        mic.drain(..FRAME_SAMPLES).collect()
                    };
                    let mut opus_buf = [0u8; 512];
                    let n = match encoder.encode(&frame, &mut opus_buf) {
                        Ok(n) => n,
                        Err(_) => continue,
                    };
                    if let Some(ct) = pace_sh.encrypt_frame(&opus_buf[..n]) {
                        let _ = pace_sh
                            .track
                            .write_sample(&webrtc::media::Sample {
                                data: bytes::Bytes::from(ct),
                                duration: Duration::from_millis(FRAME_MS),
                                ..Default::default()
                            })
                            .await;
                    }
                }
            });

            Ok(Self { sh })
        })
    }

    /// The gathered offer: ICE travels inside the SDP once gathering
    /// completes (§16.7), so a call uses only a handful of signals.
    pub fn offer(&self) -> Result<String, String> {
        runtime().block_on(async {
            let offer = self
                .sh
                .pc
                .create_offer(None)
                .await
                .map_err(|e| e.to_string())?;
            self.sh
                .pc
                .set_local_description(offer)
                .await
                .map_err(|e| e.to_string())?;
            let mut done = self.sh.pc.gathering_complete_promise().await;
            let _ = done.recv().await;
            Ok(self
                .sh
                .pc
                .local_description()
                .await
                .ok_or("call: no local description")?
                .sdp)
        })
    }

    /// Answer a received offer; returns the gathered answer SDP.
    pub fn answer(&self, remote_sdp: &str) -> Result<String, String> {
        runtime().block_on(async {
            let offer =
                RTCSessionDescription::offer(remote_sdp.to_string()).map_err(|e| e.to_string())?;
            self.sh
                .pc
                .set_remote_description(offer)
                .await
                .map_err(|e| e.to_string())?;
            let answer = self
                .sh
                .pc
                .create_answer(None)
                .await
                .map_err(|e| e.to_string())?;
            self.sh
                .pc
                .set_local_description(answer)
                .await
                .map_err(|e| e.to_string())?;
            let mut done = self.sh.pc.gathering_complete_promise().await;
            let _ = done.recv().await;
            Ok(self
                .sh
                .pc
                .local_description()
                .await
                .ok_or("call: no local description")?
                .sdp)
        })
    }

    /// The offerer consumes the answer.
    pub fn set_answer(&self, remote_sdp: &str) -> Result<(), String> {
        runtime().block_on(async {
            let answer =
                RTCSessionDescription::answer(remote_sdp.to_string()).map_err(|e| e.to_string())?;
            self.sh
                .pc
                .set_remote_description(answer)
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    /// Media keys (§16.4): this device encrypts only under `my_kid` and
    /// decrypts only `peer_kid`. Base keys come from the call secret.
    pub fn set_keys(&self, my_kid: u64, peer_kid: u64, call_secret: &[u8]) -> Result<(), String> {
        let send = sframe::derive_key(my_kid, &sframe::media_base_key(call_secret, my_kid as u8));
        let peer = sframe::derive_key(
            peer_kid,
            &sframe::media_base_key(call_secret, peer_kid as u8),
        );
        let mut keys = self.sh.keys.lock().map_err(|_| "call: keys poisoned")?;
        keys.send = Some(send);
        keys.recv.insert(peer_kid, peer);
        Ok(())
    }

    /// Microphone PCM in (mono, 48 kHz, little-endian i16).
    pub fn push_mic(&self, pcm: &[i16]) {
        if let Ok(mut mic) = self.sh.mic.lock() {
            mic.extend_from_slice(pcm);
            // Bound: a muted or stalled pacer must not balloon memory
            // (two seconds at most, then the oldest is dropped).
            if mic.len() > SAMPLE_RATE as usize * 2 {
                let drop = mic.len() - SAMPLE_RATE as usize * 2;
                mic.drain(..drop);
            }
        }
    }

    /// Decoded peer PCM out; returns the samples written.
    pub fn pull_speaker(&self, out: &mut [i16]) -> usize {
        match self.sh.speaker.lock() {
            Ok(mut sp) => {
                let n = out.len().min(sp.len());
                out[..n].copy_from_slice(&sp.drain(..n).collect::<Vec<_>>());
                n
            }
            Err(_) => 0,
        }
    }

    pub fn state(&self) -> CallState {
        runtime().block_on(async { CallState::from(self.sh.pc.connection_state()) })
    }

    pub fn close(&self) {
        self.sh.closed.store(1, Ordering::SeqCst);
        let _ = runtime().block_on(async { self.sh.pc.close().await });
    }
}
