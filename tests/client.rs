use std::cell::RefCell;
use std::collections::BTreeMap;

use stillpost_client::client::{Client, Config};
use stillpost_client::protocol::{DepositRequest, Envelope, FetchRequest};
use stillpost_client::transport::{DepositAck, FetchResponse, FetchedEnvelope, Transport};

#[derive(Default)]
struct Mock {
    boxes: RefCell<BTreeMap<[u8; 32], Vec<(u64, Envelope)>>>,
}

impl Transport for Mock {
    fn deposit(
        &self,
        req: &DepositRequest,
        _capability: &[u8],
    ) -> stillpost_client::client::Result<DepositAck> {
        let mut boxes = self.boxes.borrow_mut();
        let list = boxes.entry(req.mailbox_token).or_default();
        let seq = list.len() as u64 + 1;
        list.push((seq, req.envelope.clone()));
        Ok(DepositAck {
            seq,
            sig: vec![1; 64],
        })
    }

    fn fetch(
        &self,
        req: &FetchRequest,
        _capability: &[u8],
    ) -> stillpost_client::client::Result<FetchResponse> {
        let boxes = self.boxes.borrow();
        let envelopes = boxes
            .get(&req.mailbox_token)
            .map(|list| {
                list.iter()
                    .map(|(seq, envelope)| FetchedEnvelope {
                        seq: *seq,
                        envelope: envelope.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(FetchResponse {
            envelopes,
            next_cursor: 0,
        })
    }

    fn ack(
        &self,
        token: &[u8; 32],
        _capability: &[u8],
        seq: u64,
    ) -> stillpost_client::client::Result<()> {
        if let Some(list) = self.boxes.borrow_mut().get_mut(token) {
            list.retain(|(s, _)| *s != seq);
        }
        Ok(())
    }

    fn prekey_count(&self, _capability: &[u8]) -> stillpost_client::client::Result<u64> {
        Ok(0)
    }

    fn mailbox_delete(
        &self,
        token: &[u8; 32],
        _capability: &[u8],
    ) -> stillpost_client::client::Result<()> {
        self.boxes.borrow_mut().remove(token);
        Ok(())
    }
}

#[test]
fn send_and_receive_over_a_relay() {
    let base = std::env::temp_dir().join(format!("stillpost-client-send-{}", std::process::id()));
    let mut alice =
        Client::create(Config::new("http://relay", base.join("alice"), "alice")).unwrap();
    let mut bob = Client::create(Config::new("http://relay", base.join("bob"), "bob")).unwrap();
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();
    let intro = [7u8; 64];
    let psk = [0u8; 32];
    alice.open_session(&bob_id, &intro, &psk).unwrap();
    bob.open_session(&alice_id, &intro, &psk).unwrap();

    let relay = Mock::default();
    alice
        .send_text(&bob_id, "hello bob", &relay, b"cap")
        .unwrap();
    let got = bob.receive_from(&alice_id, &relay, b"cap").unwrap();
    assert_eq!(got, vec!["hello bob".to_string()]);
    let _ = std::fs::remove_dir_all(base);
}
