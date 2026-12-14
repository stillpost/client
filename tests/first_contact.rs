//! First contact, end to end against the reference relay: Bob
//! publishes a locator record and a contact code, registers his intro
//! mailbox, Alice verifies the pack, sends a first message through the
//! intro mailbox under the intro capability, Bob accepts the session
//! from the epoch announcement, and a reply flows back through the
//! ordinary session mailbox. Forgery attempts are refused.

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
    let base =
        std::env::temp_dir().join(format!("pamp-first-contact-{}-{name}", std::process::id()));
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
async fn first_contact_through_the_intro_mailbox() {
    let url = spawn_relay().await;
    let transport = HttpTransport::new(&url);

    let (mut bob, bob_authority, bob_base) = temp_client("bob", &url);
    let (mut alice, _alice_authority, alice_base) = temp_client("alice", &url);
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();

    // Bob's home entry: the URL of the relay and the home id of its
    // published key, with a fresh intro mailbox token.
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

    // Bob publishes his record, creates the intro mailbox and hands
    // out the pack: the record and the contact code.
    let record = bob.locator(&bob_authority, 1, home).unwrap();
    let token = bob.register_intro_mailbox(&transport).unwrap();
    assert_eq!(token, [0x3c; 32]);
    let code = bob.contact_code().unwrap();
    let handed = bob.my_locator_record().unwrap();
    assert_eq!(handed.encode().unwrap(), record.encode().unwrap());

    // A forged pack is refused: a flipped root key byte breaks the
    // signature and the account identifier.
    let mut forged = record.clone();
    forged.root_pk[0] ^= 1;
    let err = alice
        .send_first_message(&forged, &code, "hello", &transport)
        .unwrap_err();
    assert!(
        format!("{err}").contains("verify") || format!("{err}").contains("match"),
        "the forged pack is refused, got: {err}"
    );

    // A code with the wrong salt is refused too.
    let wrong_salt = stillpost_client::protocol::ContactCode {
        token: code.token,
        salt: [0x77; 16],
        intro_secret: code.intro_secret,
    };
    let err = alice
        .send_first_message(&record, &wrong_salt, "hello", &transport)
        .unwrap_err();
    assert!(
        format!("{err}").contains("contact code"),
        "the wrong salt is refused, got: {err}"
    );

    // The real first message goes through the intro mailbox.
    let ack = alice
        .send_first_message(&record, &code, "first contact hello", &transport)
        .unwrap();
    assert_eq!(ack.seq, 1);

    // Bob accepts the session from the announcement.
    let got = bob.receive_intro(&transport).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, alice_id);
    assert_eq!(got[0].1, "first contact hello");

    // Bob replies through Alice's session mailbox with the capability
    // her announcement issued.
    let bob_cap = bob.peer_deposit_capability(&alice_id).unwrap();
    bob.send_text(&alice_id, "a reply", &transport, &bob_cap)
        .unwrap();

    // Alice reads the reply from her own session mailbox.
    let alice_dev = alice.device_capability().unwrap();
    let seen = alice.receive_from(&bob_id, &transport, &alice_dev).unwrap();
    assert_eq!(seen, vec!["a reply".to_string()]);

    let _ = std::fs::remove_dir_all(bob_base);
    let _ = std::fs::remove_dir_all(alice_base);
}
