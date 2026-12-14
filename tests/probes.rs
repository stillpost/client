//! Probes (relay draft, "Probes"): an honest home passes, and a home
//! that accepts a bogus capability or serves a record this account did
//! not publish is caught.

use sha2::{Digest, Sha512};
use stillpost_client::protocol::{DepositRequest, FetchRequest};
use stillpost_client::transport::{DepositAck, FetchResponse, Transport};
use stillpost_client::{Client, Config, HttpTransport};

type R<T> = Result<T, stillpost_client::client::Error>;

/// A home that takes every deposit, whatever the capability, and
/// otherwise forwards to the honest one.
struct Careless(HttpTransport);

impl Transport for Careless {
    fn deposit(&self, _req: &DepositRequest, _cap: &[u8]) -> R<DepositAck> {
        Ok(DepositAck {
            seq: 1,
            sig: Vec::new(),
            time_bucket: 0,
        })
    }
    fn fetch(&self, req: &FetchRequest, cap: &[u8]) -> R<FetchResponse> {
        self.0.fetch(req, cap)
    }
    fn ack(&self, token: &[u8; 32], cap: &[u8], seq: u64) -> R<()> {
        self.0.ack(token, cap, seq)
    }
    fn prekey_count(&self, cap: &[u8]) -> R<u64> {
        self.0.prekey_count(cap)
    }
    fn mailbox_delete(&self, token: &[u8; 32], cap: &[u8]) -> R<()> {
        self.0.mailbox_delete(token, cap)
    }
    fn locator_resolve(
        &self,
        t: &[u8; 32],
    ) -> R<stillpost_client::protocol::LocatorResolveResponse> {
        self.0.locator_resolve(t)
    }
    fn locator_get(
        &self,
        r: &stillpost_client::protocol::LocatorGetRequest,
    ) -> R<stillpost_client::protocol::LocatorGetResponse> {
        self.0.locator_get(r)
    }
    fn home_key(&self) -> R<Vec<u8>> {
        self.0.home_key()
    }
}

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&[0x3a; 153])
        .unwrap()
        .with_merge_delay(0);
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_honest_home_passes_and_a_careless_one_is_caught() {
    let url = spawn_relay().await;
    let transport = HttpTransport::new(&url);
    let dir = tempfile::tempdir().unwrap();
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let mut client =
        Client::join(Config::new(dir.path(), "probe").with_home(&url), &authority).unwrap();
    let home_pk = transport.home_key().unwrap();
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&home_pk)[..32]);
    let home = stillpost_client::protocol::HomeEntry {
        url: url.clone(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [0x5e; 32],
    };
    tokio::task::block_in_place(|| {
        client.locator(&authority, 1, home).unwrap();
        client.register_intro_mailbox(&transport).unwrap();
        client.publish_locator(&transport).unwrap();

        let report = client.probe(&transport).unwrap();
        assert!(report.is_clean(), "an honest home: {:?}", report.violations);

        let careless = Careless(HttpTransport::new(&url));
        let report = client.probe(&careless).unwrap();
        assert_eq!(report.violations.len(), 1, "{:?}", report.violations);
        assert!(report.violations[0].contains("bogus capability"));
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_home_is_an_error_not_a_violation() {
    let url = spawn_relay().await;
    let transport = HttpTransport::new(&url);
    let dir = tempfile::tempdir().unwrap();
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let mut client = Client::join(
        Config::new(dir.path(), "probe2").with_home(&url),
        &authority,
    )
    .unwrap();
    let home_pk = transport.home_key().unwrap();
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&home_pk)[..32]);
    let home = stillpost_client::protocol::HomeEntry {
        url: url.clone(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [0x5f; 32],
    };
    tokio::task::block_in_place(|| {
        client.locator(&authority, 1, home).unwrap();
        client.register_intro_mailbox(&transport).unwrap();
        client.publish_locator(&transport).unwrap();
        let gone = HttpTransport::new("http://127.0.0.1:9");
        assert!(client.probe(&gone).is_err());
    });
}
