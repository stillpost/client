//! Client-side pin and verify of signed deposit acknowledgements. The
//! first deposit pins the home key; every later one must verify against
//! the pin with the exact returned time bucket, and a different home
//! key is a loud pin break, refused before any ciphertext is deposited.

use stillpost_client::{Client, Config, HttpTransport};

const SEED_A: [u8; 153] = [0x5a; 153];
const SEED_B: [u8; 153] = [0xa5; 153];

async fn spawn_relay(seed: &[u8]) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_home_key(seed).unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, relay.router()).await.unwrap();
    });
    (format!("http://{addr}"), handle)
}

fn temp_client(name: &str) -> (Client, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("pamp-client-acks-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (client, _phrase) =
        Client::setup(Config::new(base.clone(), name).with_home("http://unused")).unwrap();
    (client, base)
}

#[tokio::test(flavor = "multi_thread")]
async fn client_pins_and_verifies_then_refuses_a_pin_break() {
    let (url_a, _a) = spawn_relay(&SEED_A).await;
    let (url_b, _b) = spawn_relay(&SEED_B).await;

    let (mut alice, base) = temp_client("alice");
    let (mut bob, _bob_base) = temp_client("bob");

    let bob_id = bob.account_id().unwrap();
    let alice_id = alice.account_id().unwrap();
    let intro = [7u8; 64];
    let psk = [0u8; 32];
    alice
        .open_session(&bob.as_peer().unwrap(), &intro, &psk)
        .unwrap();
    bob.open_session(&alice.as_peer().unwrap(), &intro, &psk)
        .unwrap();

    let transport = HttpTransport::new(&url_a);
    // Bob creates the mailbox he fetches for this session and issues
    // Alice a deposit capability for it, out of band (relay draft,
    // "capability-issue").
    bob.register_session_mailbox(&alice.as_peer().unwrap(), &transport)
        .unwrap();
    let cap = bob
        .issue_deposit_capability(&alice.as_peer().unwrap(), &transport)
        .unwrap();

    // First deposit: a fresh sequence and a verifiable receipt.
    let ack = alice
        .send_text(&bob_id, "first through home a", &transport, &cap)
        .unwrap();
    assert_eq!(ack.seq, 1);
    assert!(
        alice.pinned_home_key.is_some(),
        "the client pinned the home key"
    );

    // The same home keeps verifying.
    alice
        .send_text(&bob_id, "second through home a", &transport, &cap)
        .unwrap();

    // A different home under the same URL shape is a pin break: loud
    // refusal before any ciphertext is deposited, and the message stays
    // in the outbox.
    let evil = HttpTransport::new(&url_b);
    let err = alice
        .send_text(&bob_id, "to the impostor", &evil, &cap)
        .unwrap_err();
    assert!(
        format!("{err}").contains("pin break"),
        "the failure names the pin break, got: {err}"
    );
    assert_eq!(
        alice.outbox.len(),
        1,
        "the refused message stays in the outbox"
    );

    let _ = std::fs::remove_dir_all(base);
}
