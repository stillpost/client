//! Relay transport for PAMP over HTTPS (https draft, "Operation
//! paths").
//!
//! Every operation is a POST to `/pamp/v1/<op>` with deterministic CBOR
//! bodies. The capability an operation needs travels in the
//! `Authorization` header and never in the body; the binding defines no
//! `X-Pamp-*` headers; a request body past the 1052672-byte frame
//! ceiling is refused locally; and errors are the plain CBOR
//! relay-error map, not an HTTP problem document.
//!
//! The transport is blocking and keeps no state; the client owns the
//! session, the capabilities and the outbox.

use std::io::Read;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::{DepositRequest, Envelope, FetchRequest};

use crate::client::{Error, Result};

/// The binding's frame ceiling: a 1 MiB envelope plus 4 KiB (https
/// draft, the capabilities block).
const MAX_FRAME: usize = 1_052_672;

/// A deposit acknowledgement: `{1: seq, 2: sig, 3: time-bucket}`. The
/// time bucket is returned so the sender can rebuild the exact signed
/// input (relay draft, "deposit").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositAck {
    pub seq: u64,
    pub sig: Vec<u8>,
    pub time_bucket: u64,
}

/// One envelope returned by a fetch, with its server sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedEnvelope {
    pub seq: u64,
    pub envelope: Envelope,
}

/// A fetch response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchResponse {
    pub envelopes: Vec<FetchedEnvelope>,
    pub next_cursor: u64,
}

/// The relay operations a client needs.
pub trait Transport {
    fn deposit(&self, req: &DepositRequest, capability: &[u8]) -> Result<DepositAck>;
    fn fetch(&self, req: &FetchRequest, capability: &[u8]) -> Result<FetchResponse>;
    fn ack(&self, token: &[u8; 32], capability: &[u8], seq: u64) -> Result<()>;
    fn prekey_count(&self, capability: &[u8]) -> Result<u64>;
    fn mailbox_delete(&self, token: &[u8; 32], capability: &[u8]) -> Result<()>;

    /// Registers the SHA-512/32 hash of a new capability under a
    /// scope, bound to a mailbox token and an expiry (relay draft,
    /// "capability-issue"). The issuer's device capability travels in
    /// the header.
    fn capability_issue(
        &self,
        _token: &[u8; 32],
        _scope: u64,
        _expiry: u64,
        _hash: &[u8; 32],
        _capability: &[u8],
    ) -> Result<()> {
        Err(Error::Transport("capability-issue not supported".into()))
    }

    /// Deletes a stored capability hash (relay draft,
    /// "capability-revoke").
    fn capability_revoke(&self, _hash: &[u8; 32], _capability: &[u8]) -> Result<()> {
        Err(Error::Transport("capability-revoke not supported".into()))
    }

    /// locator-resolve (relay draft): a contact token to a label.
    fn locator_resolve(&self, _contact_token: &[u8; 32]) -> Result<pamp::LocatorResolveResponse> {
        Err(Error::Transport("locator-resolve not supported".into()))
    }

    /// locator-get (relay draft): the record, its proof and the head.
    fn locator_get(&self, _req: &pamp::LocatorGetRequest) -> Result<pamp::LocatorGetResponse> {
        Err(Error::Transport("locator-get not supported".into()))
    }

    /// locator-publish (relay draft): commit a signed record.
    fn locator_publish(
        &self,
        _record: &pamp::LocatorRecord,
    ) -> Result<pamp::LocatorPublishResponse> {
        Err(Error::Transport("locator-publish not supported".into()))
    }

    fn push_subscribe(&self, _endpoint: &str, _keys: &[u8], _capability: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Transport("push not supported".into()))
    }

    /// Fetches the home's canonical signing key. Only the HTTPS transport
    /// carries it; a home that signs acknowledgements requires it.
    fn home_key(&self) -> Result<Vec<u8>> {
        Err(Error::Transport("home-key not supported".into()))
    }

    /// The hop's signed hop record (onion draft, "Choosing hops"; the
    /// path `GET /pamp/v1/hop-record` is pinned for -01).
    fn hop_record(&self) -> Result<Vec<u8>> {
        Err(Error::Transport("hop-record not supported".into()))
    }

    /// Registers an onion capability's hash in hop form: no device
    /// capability and no mailbox token, scope 3 (relay draft,
    /// "capability-issue"; onion draft, "Capabilities and spam").
    fn onion_capability_issue(&self, _hash: &[u8; 32], _expiry: u64) -> Result<()> {
        Err(Error::Transport(
            "onion capability-issue not supported".into(),
        ))
    }

    /// Hands an encoded `onion-layer` to a hop (relay operation 12).
    /// The hop answers the same way whatever becomes of the layer.
    fn onion_forward(&self, _layer: &[u8]) -> Result<()> {
        Err(Error::Transport("onion-forward not supported".into()))
    }

    /// The home's latest signed canary (`signed-statement` CBOR), or
    /// `None` when it has published none (relay draft, "Canary and
    /// seizure disclosure").
    fn canary(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// The home's signed seizure disclosures, each `signed-statement`
    /// CBOR.
    fn disclosures(&self) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
}

/// A PAMP relay over HTTPS.
pub struct HttpTransport {
    base: String,
    agent: ureq::Agent,
}

impl HttpTransport {
    pub fn new(base: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        HttpTransport {
            base: base.into().trim_end_matches('/').to_string(),
            agent,
        }
    }

    fn post(&self, op: &str, body: &[u8], capability: Option<&[u8]>) -> Result<Vec<u8>> {
        if body.len() > MAX_FRAME {
            return Err(Error::Transport(format!(
                "frame of {} bytes exceeds the 1052672-byte ceiling",
                body.len()
            )));
        }
        let url = format!("{}/pamp/v1/{}", self.base, op);
        let mut req = self
            .agent
            .post(&url)
            .set("Content-Type", "application/cbor")
            .set("Accept", "application/cbor");
        if let Some(cap) = capability {
            req = req.set(
                "Authorization",
                &format!("PAMP {}", URL_SAFE_NO_PAD.encode(cap)),
            );
        }
        self.check_backoff()?;
        let resp = req.send_bytes(body);
        let resp = match resp {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => {
                self.note_status(&resp);
                return Err(relay_error(resp));
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let mut out = Vec::new();
        resp.into_reader().read_to_end(&mut out)?;
        Ok(out)
    }

    fn get_raw(&self, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}/pamp/v1/{}", self.base, path);
        self.check_backoff()?;
        let resp = self.agent.get(&url).call();
        let resp = match resp {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => {
                self.note_status(&resp);
                return Err(relay_error(resp));
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let mut out = Vec::new();
        resp.into_reader().read_to_end(&mut out)?;
        Ok(out)
    }
}

/// When each home (by base URL) may be asked again after a 429: every
/// transport to that home shares it, however many are made (https draft,
/// "Rate limits": a client MUST NOT retry a 429 faster than the
/// `Retry-After` value).
fn backoff() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static B: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    B.get_or_init(Default::default)
}

impl HttpTransport {
    /// Refuses to send while a 429's `Retry-After` is still running.
    fn check_backoff(&self) -> Result<()> {
        let mut b = backoff().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = b.get(&self.base).copied() {
            let now = std::time::Instant::now();
            if now < until {
                return Err(Error::Transport(format!(
                    "relay: rate limited; retry after {} s",
                    (until - now).as_secs() + 1
                )));
            }
            b.remove(&self.base);
        }
        Ok(())
    }

    /// Records a 429's `Retry-After` (seconds; absent or unreadable means
    /// 1 s, the shortest honest wait).
    fn note_status(&self, resp: &ureq::Response) {
        if resp.status() != 429 {
            return;
        }
        let secs = resp
            .header("Retry-After")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(1)
            .max(1);
        backoff().lock().unwrap_or_else(|e| e.into_inner()).insert(
            self.base.clone(),
            std::time::Instant::now() + std::time::Duration::from_secs(secs),
        );
    }
}

/// Reads a failed response as the plain CBOR relay-error map
/// `{1: code, 2: title, 3: detail}` and surfaces it (https draft;
/// envelope.cddl `relay-error`).
fn relay_error(resp: ureq::Response) -> Error {
    let status = resp.status();
    let mut raw = Vec::new();
    let _ = resp.into_reader().read_to_end(&mut raw);
    if let Ok(v) = decode(&raw) {
        if let Value::Map(m) = &v {
            let find = |k: u64| {
                m.iter()
                    .find(|(kk, _)| *kk == Value::Uint(k))
                    .map(|(_, vv)| vv.clone())
            };
            if let (Some(Value::Uint(code)), Some(title)) = (find(1), find(2)) {
                let title = match title {
                    Value::Text(t) => t,
                    _ => return Error::Transport(format!("relay: HTTP {status}")),
                };
                let detail = match find(3) {
                    Some(Value::Text(d)) => d,
                    _ => String::new(),
                };
                return Error::Transport(format!("relay: {title} ({code}): {detail}"));
            }
        }
    }
    Error::Transport(format!("relay: HTTP {status}"))
}

impl Transport for HttpTransport {
    /// Fetches the home's canonical signing key from
    /// `GET /pamp/v1/home-key`.
    fn home_key(&self) -> Result<Vec<u8>> {
        self.get_raw("home-key")
    }

    fn hop_record(&self) -> Result<Vec<u8>> {
        self.get_raw("hop-record")
    }

    fn onion_capability_issue(&self, hash: &[u8; 32], expiry: u64) -> Result<()> {
        let body = pamp::cbor::encode(&Value::Map(vec![
            (Value::Uint(3), Value::Uint(3)),
            (Value::Uint(4), Value::Uint(expiry)),
            (Value::Uint(5), Value::Bytes(hash.to_vec())),
        ]))?;
        self.post("capability-issue", &body, None)?;
        Ok(())
    }

    fn onion_forward(&self, layer: &[u8]) -> Result<()> {
        self.post("onion-forward", layer, None)?;
        Ok(())
    }

    /// `GET /pamp/v1/canary`; a `not_found` answer is no canary. (The
    /// relay draft names no path; this one is pinned for -01.)
    fn canary(&self) -> Result<Option<Vec<u8>>> {
        let url = format!("{}/pamp/v1/canary", self.base);
        self.check_backoff()?;
        match self.agent.get(&url).call() {
            Ok(resp) => {
                let mut out = Vec::new();
                resp.into_reader().read_to_end(&mut out)?;
                Ok(Some(out))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(_, resp)) => {
                self.note_status(&resp);
                Err(relay_error(resp))
            }
            Err(e) => Err(Error::Transport(e.to_string())),
        }
    }

    /// `GET /pamp/v1/disclosures`: a CBOR array of signed statements. A
    /// home that does not serve the path has disclosed nothing.
    fn disclosures(&self) -> Result<Vec<Vec<u8>>> {
        let url = format!("{}/pamp/v1/disclosures", self.base);
        self.check_backoff()?;
        let raw = match self.agent.get(&url).call() {
            Ok(resp) => {
                let mut out = Vec::new();
                resp.into_reader().read_to_end(&mut out)?;
                out
            }
            Err(ureq::Error::Status(404, _)) => return Ok(Vec::new()),
            Err(ureq::Error::Status(_, resp)) => {
                self.note_status(&resp);
                return Err(relay_error(resp));
            }
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        match decode(&raw)? {
            Value::Array(items) => items
                .iter()
                .map(|v| pamp::cbor::encode(v).map_err(|e| Error::Pamp(e.to_string())))
                .collect(),
            _ => Err(Error::Pamp("disclosures: expected a CBOR array".into())),
        }
    }

    /// Deposits an envelope. The delivery capability travels in the
    /// header; the body's optional capability field is omitted on the
    /// wire (envelope.cddl `deposit-request`).
    fn deposit(&self, req: &DepositRequest, capability: &[u8]) -> Result<DepositAck> {
        let mut wire = req.clone();
        wire.capability = None;
        let body = wire.encode()?;
        let out = self.post("deposit", &body, Some(capability))?;
        let v = decode(&out)?;
        let m = as_map(&v)?;
        Ok(DepositAck {
            seq: as_uint(get(m, 1)?)?,
            sig: as_bytes(get(m, 2)?)?.to_vec(),
            time_bucket: as_uint(get(m, 3)?)?,
        })
    }

    fn fetch(&self, req: &FetchRequest, capability: &[u8]) -> Result<FetchResponse> {
        let mut wire = req.clone();
        wire.capability = None;
        let body = wire.encode()?;
        let out = self.post("fetch", &body, Some(capability))?;
        let v = decode(&out)?;
        let m = as_map(&v)?;
        let arr = as_array(get(m, 1)?)?;
        let mut envelopes = Vec::new();
        for e in arr {
            let em = as_map(e)?;
            // Either {1: seq, 2: envelope} or a bare envelope.
            if let Ok(envv) = get(em, 2) {
                if matches!(envv, Value::Map(_)) {
                    envelopes.push(FetchedEnvelope {
                        seq: as_uint(get(em, 1)?)?,
                        envelope: Envelope::from_value(envv)?,
                    });
                    continue;
                }
            }
            let seq = get(em, 5).ok().and_then(|v| as_uint(v).ok()).unwrap_or(0);
            envelopes.push(FetchedEnvelope {
                seq,
                envelope: Envelope::from_value(e)?,
            });
        }
        let next_cursor = get(m, 2).ok().and_then(|v| as_uint(v).ok()).unwrap_or(0);
        Ok(FetchResponse {
            envelopes,
            next_cursor,
        })
    }

    /// Acknowledges receipt. The device capability travels in the
    /// header; the body is `{1: token, 3: seq}` (envelope.cddl
    /// `ack-request`).
    fn ack(&self, token: &[u8; 32], capability: &[u8], seq: u64) -> Result<()> {
        let body = encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(token.to_vec())),
            (Value::Uint(3), Value::Uint(seq)),
        ]))?;
        self.post("ack", &body, Some(capability))?;
        Ok(())
    }

    /// `prekey-count` is reserved in this revision: a draft-00 home
    /// answers `not_found` (relay draft, "prekey-count"). Devices track
    /// their own spool use (core document).
    fn prekey_count(&self, capability: &[u8]) -> Result<u64> {
        let body = encode(&Value::Map(Vec::new()))?;
        let _ = self.post("prekey-count", &body, Some(capability))?;
        Err(Error::Transport(
            "prekey-count is reserved on draft-00 homes".into(),
        ))
    }

    fn mailbox_delete(&self, token: &[u8; 32], capability: &[u8]) -> Result<()> {
        let body = encode(&Value::Map(vec![(
            Value::Uint(2),
            Value::Bytes(token.to_vec()),
        )]))?;
        self.post("mailbox-delete", &body, Some(capability))?;
        Ok(())
    }

    /// capability-issue (relay draft, "capability-issue"): the body is
    /// `{2: token, 3: scope, 4: expiry, 5: hash}`; the issuer's device
    /// capability travels in the header.
    fn capability_issue(
        &self,
        token: &[u8; 32],
        scope: u64,
        expiry: u64,
        hash: &[u8; 32],
        capability: &[u8],
    ) -> Result<()> {
        let body = encode(&Value::Map(vec![
            (Value::Uint(2), Value::Bytes(token.to_vec())),
            (Value::Uint(3), Value::Uint(scope)),
            (Value::Uint(4), Value::Uint(expiry)),
            (Value::Uint(5), Value::Bytes(hash.to_vec())),
        ]))?;
        self.post("capability-issue", &body, Some(capability))?;
        Ok(())
    }

    /// capability-revoke (relay draft, "capability-revoke"): the body
    /// is `{2: hash}`; the device capability travels in the header.
    fn capability_revoke(&self, hash: &[u8; 32], capability: &[u8]) -> Result<()> {
        let body = encode(&Value::Map(vec![(
            Value::Uint(2),
            Value::Bytes(hash.to_vec()),
        )]))?;
        self.post("capability-revoke", &body, Some(capability))?;
        Ok(())
    }

    /// `locator-resolve-request` is `{1: contact token}` (locator.cddl);
    /// no capability travels with it.
    fn locator_resolve(&self, contact_token: &[u8; 32]) -> Result<pamp::LocatorResolveResponse> {
        let body = encode(&Value::Map(vec![(
            Value::Uint(1),
            Value::Bytes(contact_token.to_vec()),
        )]))?;
        let out = self.post("locator-resolve", &body, None)?;
        Ok(pamp::LocatorResolveResponse::from_value(&decode(&out)?)?)
    }

    /// `locator-get-request` is `{1: label, ? 2: include proof}`
    /// (locator.cddl), plus the reference's field 3, the newest tree
    /// size this client has seen.
    fn locator_get(&self, req: &pamp::LocatorGetRequest) -> Result<pamp::LocatorGetResponse> {
        let body = encode(&req.to_value())?;
        let out = self.post("locator-get", &body, None)?;
        Ok(pamp::LocatorGetResponse::from_value(&decode(&out)?)?)
    }

    /// `locator-publish-request` is `{1: signed record}` (locator.cddl).
    fn locator_publish(
        &self,
        record: &pamp::LocatorRecord,
    ) -> Result<pamp::LocatorPublishResponse> {
        let body = encode(&Value::Map(vec![(Value::Uint(1), record.to_value())]))?;
        let out = self.post("locator-publish", &body, None)?;
        Ok(pamp::LocatorPublishResponse::from_value(&decode(&out)?)?)
    }

    /// push-subscribe: `{2: endpoint, 3: keys}` (envelope.cddl
    /// `push-subscribe-request`).
    fn push_subscribe(&self, endpoint: &str, keys: &[u8], capability: &[u8]) -> Result<Vec<u8>> {
        let body = encode(&Value::Map(vec![
            (Value::Uint(2), Value::Text(endpoint.to_string())),
            (Value::Uint(3), Value::Bytes(keys.to_vec())),
        ]))?;
        let out = self.post("push-subscribe", &body, Some(capability))?;
        let v = decode(&out)?;
        let m = as_map(&v)?;
        Ok(as_bytes(get(m, 1)?)?.to_vec())
    }
}

fn get(m: &[(Value, Value)], k: u64) -> Result<&Value> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .map(|(_, vv)| vv)
        .ok_or_else(|| Error::Transport(format!("relay: missing field {k}")))
}

fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(Error::Transport("relay: expected a map".into())),
    }
}

fn as_uint(v: &Value) -> Result<u64> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => Err(Error::Transport("relay: expected a uint".into())),
    }
}

fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::Transport("relay: expected bytes".into())),
    }
}

fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::Transport("relay: expected an array".into())),
    }
}
