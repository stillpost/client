//! Healing and epoch rotation, end to end: the 32-message cadence
//! fires a rekey that rides an ordinary message, both chains heal
//! across it, and the healed side announces a new mailbox epoch that
//! the peer addresses from then on (core draft, "Healing triggers";
//! relay draft, "Mailbox token").

use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

const SEED: [u8; 153] = [0x5a; 153];

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    tokio::spawn(async move {
        axum::serve(listener, relay.router()).await.unwrap();
    });
    format!("http://{addr}")
}

fn temp_client(
    name: &str,
    url: &str,
) -> (Client, stillpost_client::RootAuthority, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("pamp-healing-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let client = Client::join(
        Config::new(base.join("store"), name).with_home(url),
        &authority,
    )
    .unwrap();
    (client, authority, base)
}

#[tokio::test(flavor = "multi_thread")]
async fn rekeys_heal_and_epochs_rotate() {
    let url = spawn_relay().await;
    let transport = HttpTransport::new(&url);

    let (mut bob, bob_authority, bob_base) = temp_client("bob", &url);
    let (mut alice, _alice_authority, alice_base) = temp_client("alice", &url);
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();

    // First contact: Alice writes through Bob's intro mailbox.
    let home_pk = transport.home_key().unwrap();
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&home_pk)[..32]);
    let home = stillpost_client::protocol::HomeEntry {
        url: url.clone(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [0x3c; 32],
    };
    let record = bob.locator(&bob_authority, 1, home).unwrap();
    bob.register_intro_mailbox(&transport).unwrap();
    let code = bob.contact_code().unwrap();
    alice
        .send_first_message(&record, &code, "first contact", &transport)
        .unwrap();

    // Bob accepts and announces his epoch-0 mailbox back.
    let got = bob.receive_intro(&transport).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, "first contact");
    let bob_side_cap = bob.peer_deposit_capability(&alice_id).unwrap();

    // Alice learns Bob's announcement; it is not a message.
    let alice_dev = alice.device_capability().unwrap();
    let seen = alice.receive_from(&bob_id, &transport, &alice_dev).unwrap();
    assert!(seen.is_empty(), "an announcement is not a message");

    // Bob replies 33 times. His 33rd send carries his rekey, round 1,
    // encapsulated to Alice's ratchet offer from her session-init.
    for i in 0..33 {
        bob.send_text(&alice_id, &format!("reply {i}"), &transport, &bob_side_cap)
            .unwrap();
    }

    // Alice processes the batch: every message opens, the riding rekey
    // heals her chain, and the completed rekey rotates her mailbox
    // epoch.
    let texts = alice.receive_from(&bob_id, &transport, &alice_dev).unwrap();
    assert_eq!(texts.len(), 33, "every message opens across the heal");
    assert!(texts.contains(&"reply 0".to_string()));
    assert!(texts.contains(&"reply 32".to_string()));

    // Bob learns Alice's epoch-1 announcement.
    let bob_dev = bob.device_capability().unwrap();
    bob.receive_from(&alice_id, &transport, &bob_dev).unwrap();

    // Bob now deposits to Alice's epoch-1 mailbox with the new
    // capability her announcement issued.
    let new_cap = bob.peer_deposit_capability(&alice_id).unwrap();
    bob.send_text(&alice_id, "after rotation", &transport, &new_cap)
        .unwrap();

    // Alice's dual fetch (current epoch and the previous one) finds it.
    let more = alice.receive_from(&bob_id, &transport, &alice_dev).unwrap();
    assert_eq!(more, vec!["after rotation".to_string()]);

    let _ = std::fs::remove_dir_all(bob_base);
    let _ = std::fs::remove_dir_all(alice_base);
}
