//! Two homes, end to end: the record names both homes, first contact
//! deposits to both, replies fan out to both, the replay window
//! deduplicates the double fetch, and killing one home costs latency,
//! not messages (relay draft, "Homes, two of them").

use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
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

fn temp_client(
    name: &str,
    url_a: &str,
    url_b: &str,
) -> (Client, stillpost_client::RootAuthority, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("pamp-two-homes-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let client = Client::join(
        Config::new(base.join("store"), name)
            .with_home(url_a)
            .with_home(url_b),
        &authority,
    )
    .unwrap();
    (client, authority, base)
}

fn home_entry(url: &str, pk: &[u8], intro: [u8; 32]) -> stillpost_client::protocol::HomeEntry {
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(pk)[..32]);
    stillpost_client::protocol::HomeEntry {
        url: url.to_string(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: intro,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_homes_fan_out_and_survive_a_loss() {
    let (url_a, handle_a) = spawn_relay(&SEED_A).await;
    let (url_b, handle_b) = spawn_relay(&SEED_B).await;
    let transport_a = HttpTransport::new(&url_a);

    let (mut bob, bob_authority, bob_base) = temp_client("bob", &url_a, &url_b);
    let (mut alice, _alice_authority, alice_base) = temp_client("alice", &url_a, &url_b);
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();

    let pk_a = transport_a.home_key().unwrap();
    let pk_b = HttpTransport::new(&url_b).home_key().unwrap();
    let home_a = home_entry(&url_a, &pk_a, [0x3c; 32]);
    let home_b = home_entry(&url_b, &pk_b, [0x3d; 32]);

    // Bob's record names both homes; his intro mailbox registers at
    // both.
    let record = bob.locator2(&bob_authority, 1, home_a, home_b).unwrap();
    assert_eq!(record.homes.len(), 2);
    let token = bob.register_intro_mailbox(&transport_a).unwrap();
    assert_eq!(token, [0x3c; 32]);
    let code = bob.contact_code().unwrap();

    // First contact deposits to both homes' intro mailboxes.
    alice
        .send_first_message(&record, &code, "first through both", &transport_a)
        .unwrap();
    assert!(alice.second_home_key.is_some(), "the second home is pinned");

    // Bob fetches both intro mailboxes and announces back with
    // per-home capabilities.
    let got = bob.receive_intro(&transport_a).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, "first through both");

    // Alice learns the announcement; the duplicate from the second
    // home is replay-deduplicated.
    let alice_dev = alice.device_capability().unwrap();
    let seen = alice
        .receive_from(&bob_id, &transport_a, &alice_dev)
        .unwrap();
    assert!(seen.is_empty(), "an announcement is not a message");

    // Bob replies; the fan-out deposits to both of Alice's mailboxes.
    let bob_side_cap = bob.peer_deposit_capability(&alice_id).unwrap();
    bob.send_text(&alice_id, "reply to both", &transport_a, &bob_side_cap)
        .unwrap();
    let texts = alice
        .receive_from(&bob_id, &transport_a, &alice_dev)
        .unwrap();
    assert_eq!(texts.len(), 1, "the double fetch deduplicates");
    assert_eq!(texts[0], "reply to both");

    // Home B dies. Alice's next send still succeeds; Bob still
    // receives it. A home failure costs latency, not messages.
    handle_b.abort();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    bob.send_text(&alice_id, "after the loss", &transport_a, &bob_side_cap)
        .unwrap();
    let more = alice
        .receive_from(&bob_id, &transport_a, &alice_dev)
        .unwrap();
    assert_eq!(more, vec!["after the loss".to_string()]);

    let _ = handle_a.abort();
    let _ = std::fs::remove_dir_all(bob_base);
    let _ = std::fs::remove_dir_all(alice_base);
}
