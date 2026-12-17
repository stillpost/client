//! First contact through the key transparency log, end to end against
//! the reference relay (relay draft, "locator-publish", "locator-resolve",
//! "locator-get"; locator draft, "Key transparency", "Merge delay",
//! "Staged updates and the veto window"). No record travels out of band:
//! Alice holds only Bob's contact code.

use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

const SEED: [u8; 153] = [0x5a; 153];

async fn spawn_relay(merge_delay: u64) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&SEED)
        .unwrap()
        .with_merge_delay(merge_delay);
    tokio::spawn(async move {
        axum::serve(listener, relay.router()).await.unwrap();
    });
    format!("http://{addr}")
}

fn temp_client(
    tag: &str,
    name: &str,
    url: &str,
) -> (Client, stillpost_client::RootAuthority, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "pamp-transparency-{}-{tag}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let client = Client::join(
        Config::new(base.join("store"), name).with_home(url),
        &authority,
    )
    .unwrap();
    (client, authority, base)
}

fn home(url: &str, transport: &HttpTransport) -> stillpost_client::protocol::HomeEntry {
    let pk = transport.home_key().unwrap();
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&pk)[..32]);
    stillpost_client::protocol::HomeEntry {
        url: url.to_string(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [0x3c; 32],
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test(flavor = "multi_thread")]
async fn first_contact_through_the_log() {
    let url = spawn_relay(0).await;
    let transport = HttpTransport::new(&url);
    let (mut bob, bob_authority, bob_base) = temp_client("log", "bob", &url);
    let (mut alice, _a, alice_base) = temp_client("log", "alice", &url);
    let alice_id = alice.account_id().unwrap();

    // Bob builds, registers and publishes; with no merge delay the
    // record is in the first head at once.
    bob.locator(&bob_authority, 1, home(&url, &transport))
        .unwrap();
    bob.register_intro_mailbox(&transport).unwrap();
    let published = bob.publish_locator(&transport).unwrap();
    assert_eq!(published[0].expected_size, 1);
    let code = bob.contact_code().unwrap();

    // Alice holds only the code. The log gives her the record, proved.
    let (found, ack) = alice
        .first_contact(&code, "found you through the log", &transport)
        .unwrap();
    assert_eq!(found.record.version, 1);
    assert!(found.staged.is_none());
    assert_eq!(ack.expect("a deposit").seq, 1);
    let got = bob.receive_intro(&transport).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, alice_id);
    assert_eq!(got[0].1, "found you through the log");

    // The same version again is stale: only higher versions enter.
    assert!(bob.publish_locator(&transport).is_err());

    // A staged update enters the log and comes back as pending; the
    // current record keeps being served until its effective time.
    let staged_home = home(&url, &transport);
    bob.locator_staged(&bob_authority, 2, staged_home, now() + 3600)
        .unwrap();
    bob.publish_locator(&transport).unwrap();
    let seen = alice.lookup(&code, &transport).unwrap();
    assert_eq!(seen.record.version, 1, "the current record is served");
    assert_eq!(
        seen.staged.as_ref().map(|r| r.version),
        Some(2),
        "the staged update shows as pending"
    );
    // That lookup proved the size-2 head extends the size-1 head and
    // remembered it.
    let (size, _) = alice.kt_heads.values().next().unwrap().clone();
    assert_eq!(size, 2);

    // A remembered head the log does not extend is a fork: refused.
    let pin = alice.kt_heads.keys().next().unwrap().clone();
    alice.kt_heads.insert(pin, (1, "00".repeat(32)));
    let err = alice.lookup(&code, &transport).unwrap_err();
    assert!(
        format!("{err}").contains("consistent"),
        "a forked log is refused, got: {err}"
    );

    let _ = std::fs::remove_dir_all(bob_base);
    let _ = std::fs::remove_dir_all(alice_base);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_inside_its_merge_delay_is_not_served() {
    let url = spawn_relay(24 * 60 * 60).await;
    let transport = HttpTransport::new(&url);
    let (mut bob, bob_authority, bob_base) = temp_client("delay", "bob", &url);
    let (mut alice, _a, alice_base) = temp_client("delay", "alice", &url);

    bob.locator(&bob_authority, 1, home(&url, &transport))
        .unwrap();
    let published = bob.publish_locator(&transport).unwrap();
    assert_eq!(published[0].expected_size, 1);
    assert!(published[0].merge_at >= now() + 24 * 60 * 60 - 5);
    let code = bob.contact_code().unwrap();

    // The token resolves (the index is written at publish), but no
    // merged record exists yet, so nothing is served or trusted.
    assert!(alice.lookup(&code, &transport).is_err());

    let _ = std::fs::remove_dir_all(bob_base);
    let _ = std::fs::remove_dir_all(alice_base);
}
