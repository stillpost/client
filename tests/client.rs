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
            // A home with no published signing key: the client accepts an
            // empty signature.
            sig: Vec::new(),
            time_bucket: 0,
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

    fn home_key(&self) -> stillpost_client::client::Result<Vec<u8>> {
        // A fixed pretend home key so the mock can pin it.
        Ok(vec![0x5a; 100])
    }
}

fn hex_id(id: &[u8; 48]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn roster_locator_backup_sync_and_search() {
    let base =
        std::env::temp_dir().join(format!("stillpost-client-features-{}", std::process::id()));
    let (mut alice, alice_phrase) =
        Client::setup(Config::new(base.join("alice"), "alice").with_home("http://relay")).unwrap();
    let (mut bob, _bob_phrase) =
        Client::setup(Config::new(base.join("bob"), "bob").with_home("http://relay")).unwrap();
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();
    let authority = stillpost_client::RootAuthority::from_phrase(&alice_phrase).unwrap();

    let root = alice.identity.root_public().unwrap();
    assert_eq!(root.to_bytes(), authority.public().to_bytes());
    let roster = alice.roster(&authority, 1).unwrap();
    Client::verify_roster(&roster, &root).unwrap();
    let rev = alice
        .revoke(&authority, bob.identity.device_bytes().unwrap(), 1, 2)
        .unwrap();
    Client::verify_revocation(&rev, &root).unwrap();
    let st = alice.succession(&authority, &bob_id).unwrap();
    Client::verify_succession(&st, &root).unwrap();

    let home = stillpost_client::protocol::HomeEntry {
        url: "https://relay.example".into(),
        home_id: [1; 32],
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [2; 32],
    };
    let locator = alice.locator(&authority, 1, home).unwrap();
    // Field 8 covers the draft's field set, not fields 8 and 9 (locator
    // draft, "Signing"), so the log can fill the proof in.
    stillpost_client::protocol::crypto::root_verify(
        &root,
        &locator.signed_bytes().unwrap(),
        &locator.root_sig,
    )
    .unwrap();
    locator.verify_signature(locator.issued_at).unwrap();
    let mut whole = locator.clone();
    whole.root_sig.clear();
    assert!(
        stillpost_client::protocol::crypto::root_verify(
            &root,
            &whole.encode().unwrap(),
            &locator.root_sig
        )
        .is_err(),
        "the whole-record encoding is not the signed input"
    );

    let backup = alice.backup("a strong password").unwrap();
    let (mut restored, _phrase) =
        Client::setup(Config::new(base.join("restored"), "r").with_home("http://relay")).unwrap();
    restored.restore(&backup, "a strong password").unwrap();
    assert_eq!(restored.identity.account_id, alice.identity.account_id);

    // sync.cddl's `[1* conversation-entry]`: an account with no
    // conversations cannot sync, so give Alice one first.
    alice
        .add_contact(stillpost_client::Contact {
            account_id: hex_id(&bob_id),
            name: "Bob".into(),
            verified: false,
        })
        .unwrap();
    let key = [9u8; 32];
    let blob = alice.sync_blob(&key).unwrap();
    alice.apply_sync(&blob, &key, None).unwrap();

    let bob_kem = bob.identity.device_kem_public().unwrap();
    let psk = [0u8; 32];
    let ct = alice
        .start_session(&bob.as_peer().unwrap(), &bob_kem, &psk)
        .unwrap();
    bob.accept_session(&alice.as_peer().unwrap(), &ct, &psk)
        .unwrap();
    let relay = Mock::default();
    alice
        .send_text(&bob_id, "searchable words", &relay, b"cap")
        .unwrap();
    bob.receive_from(&alice_id, &relay, b"cap").unwrap();
    assert_eq!(bob.search("searchable").len(), 1);
    assert!(bob.messages.iter().any(|m| m.direction == "in"));
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn send_and_receive_over_a_relay() {
    let base = std::env::temp_dir().join(format!("stillpost-client-send-{}", std::process::id()));
    let (mut alice, _phrase_a) =
        Client::setup(Config::new(base.join("alice"), "alice").with_home("http://relay")).unwrap();
    let (mut bob, _phrase_b) =
        Client::setup(Config::new(base.join("bob"), "bob").with_home("http://relay")).unwrap();
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();
    let intro = [7u8; 64];
    let psk = [0u8; 32];
    alice
        .open_session(&bob.as_peer().unwrap(), &intro, &psk)
        .unwrap();
    bob.open_session(&alice.as_peer().unwrap(), &intro, &psk)
        .unwrap();

    let relay = Mock::default();
    alice
        .send_text(&bob_id, "hello bob", &relay, b"cap")
        .unwrap();
    alice
        .send_reaction(&bob_id, 1, "thumbs up", &relay, b"cap")
        .unwrap();
    alice
        .send_edit(&bob_id, 1, "hello bob, edited", &relay, b"cap")
        .unwrap();
    let got = bob.receive_from(&alice_id, &relay, b"cap").unwrap();
    assert_eq!(got, vec!["hello bob".to_string()]);
    assert!(bob.messages.iter().any(|m| m.content_type == 3));
    assert!(bob.messages.iter().any(|m| m.content_type == 5));
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn root_key_is_not_stored_on_devices() {
    let base = std::env::temp_dir().join(format!("stillpost-client-root-{}", std::process::id()));
    let dir = base.join("alice");
    let cfg = Config::new(&dir, "alice").with_home("http://relay");
    let (alice, phrase) = Client::setup(cfg.clone()).unwrap();
    let raw = std::fs::read_to_string(dir.join("client.json")).unwrap();
    assert!(!raw.contains("root_seed"));
    assert!(!raw.contains(&phrase));
    assert_eq!(raw.matches("root_pk").count(), 1);

    let authority = stillpost_client::RootAuthority::from_phrase(&phrase).unwrap();
    let bob = Client::join(
        Config::new(base.join("bob"), "bob").with_home("http://relay"),
        &authority,
    )
    .unwrap();
    assert_eq!(bob.identity.account_id, alice.identity.account_id);
    assert_ne!(bob.identity.device_id, alice.identity.device_id);

    let (carol, _authority) = Client::recover(
        Config::new(base.join("carol"), "carol").with_home("http://relay"),
        &phrase,
    )
    .unwrap();
    assert_eq!(carol.identity.account_id, alice.identity.account_id);

    let loaded = Client::load(cfg).unwrap();
    assert_eq!(loaded.identity.account_id, alice.identity.account_id);
    assert_eq!(
        loaded.identity.root_public().unwrap().to_bytes(),
        authority.public().to_bytes()
    );
    assert!(Client::open(Config::new(base.join("nobody"), "n").with_home("http://relay")).is_err());
    let _ = std::fs::remove_dir_all(base);
}
