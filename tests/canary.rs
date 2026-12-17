//! The canary and seizure disclosures, checked the way the relay draft
//! asks ("Canary and seizure disclosure"): verified under the pinned
//! home key, pinned on first sight, refused once silent, late or
//! forged.

use pamp::Statement;
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

const SEED: [u8; 153] = [0x2e; 153];

fn now_bucket() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
}

async fn start(relay: stillpost_relay::Relay) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    format!("http://{addr}")
}

fn client_pinned_to(url: &str, dir: &tempfile::TempDir) -> Client {
    let (mut client, _phrase) =
        Client::setup(Config::new(dir.path(), "canary").with_home(url)).unwrap();
    let pk = HttpTransport::new(url).home_key().unwrap();
    client.pinned_home_key = Some(hex::encode(pk));
    client
}

#[tokio::test(flavor = "multi_thread")]
async fn a_canary_is_pinned_then_its_absence_is_refused() {
    let dir = tempfile::tempdir().unwrap();

    // A home that never published: reported, not refused.
    let url = start(stillpost_relay::Relay::new().with_home_key(&SEED).unwrap()).await;
    let mut client = client_pinned_to(&url, &dir);
    let t = HttpTransport::new(&url);
    let health = tokio::task::block_in_place(|| client.check_home(&t)).unwrap();
    assert_eq!(health.canary_bucket, None);
    assert!(health.disclosed.is_empty());

    // The same key publishes a canary and a disclosure: both verify.
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    let bucket = now_bucket();
    relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 0,
            previous: [0u8; 32],
        })
        .unwrap();
    relay
        .publish_statement(Statement::Seizure {
            tokens: vec![[0x77; 32]],
            bucket,
        })
        .unwrap();
    let url2 = start(relay).await;
    let t2 = HttpTransport::new(&url2);
    let health = tokio::task::block_in_place(|| client.check_home(&t2)).unwrap();
    assert_eq!(health.canary_bucket, Some(bucket));
    assert_eq!(health.disclosed, vec![[0x77; 32]]);

    // Back at a home with the same key and no canary: now that one was
    // seen, silence is a refusal.
    let err = tokio::task::block_in_place(|| client.check_home(&t)).unwrap_err();
    assert!(err.to_string().contains("canary gone"), "{err}");

    // A late canary is refused too.
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket: bucket - pamp::CANARY_DEADLINE_BUCKETS - 5,
            sequence: 0,
            previous: [0u8; 32],
        })
        .unwrap();
    let late = HttpTransport::new(start(relay).await);
    let err = tokio::task::block_in_place(|| client.check_home(&late)).unwrap_err();
    assert!(err.to_string().contains("canary late"), "{err}");

    // The pin survives a reload.
    let reloaded = Client::open(client.config.clone()).unwrap();
    assert_eq!(reloaded.canaries.values().copied().max(), Some(bucket));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_canary_under_another_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket: now_bucket(),
            sequence: 0,
            previous: [0u8; 32],
        })
        .unwrap();
    let url = start(relay).await;
    let mut client = client_pinned_to(&url, &dir);
    // A different home (different key) this client never pinned.
    let other = HttpTransport::new(start(stillpost_relay::Relay::new()).await);
    let err = tokio::task::block_in_place(|| client.check_home(&other)).unwrap_err();
    assert!(err.to_string().contains("not a pinned one"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chained_canary_only_moves_forward() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = now_bucket();
    // A home keeping a chain: 1 then 2, each committing to the last.
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    let first = relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 1,
            previous: [0u8; 32],
        })
        .unwrap();
    let mark1 = pamp::SignedStatement::decode(&first)
        .unwrap()
        .canary_mark()
        .unwrap();
    assert_eq!(mark1.0, 1);
    relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 2,
            previous: mark1.1,
        })
        .unwrap();
    let url = start(relay).await;
    let mut client = client_pinned_to(&url, &dir);
    tokio::task::block_in_place(|| client.check_home(&HttpTransport::new(&url))).unwrap();
    let mark = client.canary_chain.values().next().unwrap();
    assert_eq!(mark.0, 2, "the chain mark follows the served canary");

    // A fork: sequence 2 again, but a different statement (its previous
    // names another history).
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 1,
            previous: [0u8; 32],
        })
        .unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 2,
            previous: [0x55; 32],
        })
        .unwrap();
    let forked = HttpTransport::new(start(relay).await);
    let err = tokio::task::block_in_place(|| client.check_home(&forked)).unwrap_err();
    assert!(err.to_string().contains("canary fork"), "{err}");

    // A rollback to an unchained canary is refused as well.
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket,
            sequence: 0,
            previous: [0u8; 32],
        })
        .unwrap();
    let old = HttpTransport::new(start(relay).await);
    let err = tokio::task::block_in_place(|| client.check_home(&old)).unwrap_err();
    assert!(err.to_string().contains("unchained"), "{err}");
}
