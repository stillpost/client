//! Pairing a second device, then messaging with per-device sessions:
//! Bob's messages reach both of Alice's devices, and either of Alice's
//! devices reaches Bob.

use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport, RootAuthority};

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&[0x4e; 153])
        .unwrap()
        .with_merge_delay(0);
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    url
}

/// A new account with a published record at `url`.
fn account(url: &str, dir: &tempfile::TempDir, name: &str, intro: u8) -> (Client, RootAuthority) {
    let (authority, _phrase) = RootAuthority::generate().unwrap();
    let mut c = Client::join(
        Config::new(dir.path().join("store"), name).with_home(url),
        &authority,
    )
    .unwrap();
    let t = HttpTransport::new(url);
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(t.home_key().unwrap())[..32]);
    let home = stillpost_client::protocol::HomeEntry {
        url: url.to_string(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [intro; 32],
    };
    c.locator(&authority, 1, home).unwrap();
    c.register_intro_mailbox(&t).unwrap();
    c.publish_locator(&t).unwrap();
    (c, authority)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_joins_the_conversation() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, alice_auth) = account(&url, &dirs[0], "alice-phone", 0x11);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x22);
        let (alice_id, bob_id) = (alice.account_id().unwrap(), bob.account_id().unwrap());

        // First contact, Alice to Bob, and Bob's announcement back.
        let code = bob.contact_code().unwrap();
        alice.first_contact(&code, "hi bob", &t).unwrap();
        let got = bob.receive_intro(&t).unwrap();
        assert_eq!(got, vec![(alice_id, "hi bob".to_string())]);
        let dev = alice.device_capability().unwrap();
        alice.receive_from(&bob_id, &t, &dev).unwrap();

        // Alice pairs a laptop: offer, join, accept, finish.
        let payload = alice.pair_offer().unwrap();
        let pending = Client::pair_join(
            Config::new(dirs[2].path().join("store"), "alice-laptop"),
            &payload,
        )
        .unwrap();
        let laptop_id = alice.pair_accept(&alice_auth, &t).unwrap();
        let mut laptop = pending.finish().unwrap();
        assert_eq!(laptop.account_id().unwrap(), alice_id);
        assert_eq!(laptop.identity.device_bytes().unwrap(), laptop_id);
        assert_eq!(
            alice.my_locator_record().unwrap().roster.devices.len(),
            2,
            "the roster lists both devices"
        );

        // Bob accepts the laptop's session through his intro mailbox and
        // announces his mailbox back; the laptop learns it.
        bob.receive_intro(&t).unwrap();
        assert_eq!(
            bob.peer_devices(&alice_id).len(),
            2,
            "Bob has a session with each device"
        );
        let ldev = laptop.device_capability().unwrap();
        laptop.receive_from(&bob_id, &t, &ldev).unwrap();
        // The phone's intro mailbox held the laptop's... nothing for it.
        alice.receive_intro(&t).unwrap();

        // Bob writes once; both of Alice's devices read it.
        let cap = bob.peer_deposit_capability(&alice_id).unwrap();
        bob.send_text(&alice_id, "to every alice", &t, &cap)
            .unwrap();
        assert_eq!(
            alice.receive_from(&bob_id, &t, &dev).unwrap(),
            vec!["to every alice"]
        );
        assert_eq!(
            laptop.receive_from(&bob_id, &t, &ldev).unwrap(),
            vec!["to every alice"]
        );

        // Either of Alice's devices reaches Bob, each on its own session,
        // so their sending chains never collide.
        let bdev = bob.device_capability().unwrap();
        let c1 = alice.peer_deposit_capability(&bob_id).unwrap();
        alice.send_text(&bob_id, "from the phone", &t, &c1).unwrap();
        let c2 = laptop.peer_deposit_capability(&bob_id).unwrap();
        laptop
            .send_text(&bob_id, "from the laptop", &t, &c2)
            .unwrap();
        let mut got = bob.receive_from(&alice_id, &t, &bdev).unwrap();
        got.sort();
        assert_eq!(got, vec!["from the laptop", "from the phone"]);

        // The laptop survives a reload.
        let reloaded = Client::open(laptop.config.clone()).unwrap();
        assert_eq!(reloaded.account_id().unwrap(), alice_id);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_does_not_pair() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x31);
        let mut payload = alice.pair_offer().unwrap();
        payload[0] ^= 1; // the commitment no longer matches the bundle
        let err = Client::pair_join(Config::new(dirs[1].path().join("s"), "x"), &payload)
            .err()
            .unwrap();
        assert!(err.to_string().contains("commitment"), "{err}");
    });
}
