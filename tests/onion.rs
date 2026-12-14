//! A message through two onion hops (onion draft): the hops' records
//! are read and verified, single-use capabilities are registered, and
//! the recipient reads the message from the home that never saw the
//! sender's address.

use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

async fn spawn_relay(seed: u8) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&[seed; 153])
        .unwrap()
        .with_public_url(url.clone())
        .with_insecure_outbound();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_through_two_hops_arrives() {
    let home = spawn_relay(0x11).await;
    let hop1 = spawn_relay(0x22).await;
    let hop2 = spawn_relay(0x33).await;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mut alice, _) =
        Client::setup(Config::new(dir_a.path(), "alice").with_home(&home)).unwrap();
    let (mut bob, _) = Client::setup(Config::new(dir_b.path(), "bob").with_home(&home)).unwrap();
    let (alice_id, bob_id) = (alice.account_id().unwrap(), bob.account_id().unwrap());
    let (intro, psk) = ([7u8; 64], [0u8; 32]);
    alice
        .open_session(&bob.as_peer().unwrap(), &intro, &psk)
        .unwrap();
    bob.open_session(&alice.as_peer().unwrap(), &intro, &psk)
        .unwrap();

    tokio::task::block_in_place(|| {
        let transport = HttpTransport::new(&home);
        bob.register_session_mailbox(&alice.as_peer().unwrap(), &transport)
            .unwrap();
        let cap = bob
            .issue_deposit_capability(&alice.as_peer().unwrap(), &transport)
            .unwrap();

        // Unpinned: refused before anything is sealed or sent.
        let hops = vec![
            Client::onion_hop(&hop1).unwrap(),
            Client::onion_hop(&hop2).unwrap(),
        ];
        let err = alice
            .send_onion(&bob_id, "too early", &hops, &cap)
            .unwrap_err();
        assert!(err.to_string().contains("not pinned"), "{err}");
        assert!(alice.outbox.is_empty());

        // Pinned (as an earlier ordinary contact would have left it).
        alice.pinned_home_key = Some(hex::encode(transport.home_key().unwrap()));
        alice
            .send_onion(&bob_id, "through two hops", &hops, &cap)
            .unwrap();

        let dev = bob.device_capability().unwrap();
        let mut got = Vec::new();
        for _ in 0..60 {
            got = bob.receive_from(&alice_id, &transport, &dev).unwrap();
            if !got.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(got, vec!["through two hops".to_string()]);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hop_record_naming_another_address_is_refused() {
    // A relay whose public URL is not where it is reached.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new().with_public_url("https://elsewhere.example");
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    let err = tokio::task::block_in_place(|| Client::onion_hop(&url)).unwrap_err();
    assert!(err.to_string().contains("another address"), "{err}");
}
