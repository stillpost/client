//! The draft-00 MUSTs this client upholds, each driven end to end
//! against the reference relay: padded envelopes (shaping), the
//! one-time spool (core), equivocation evidence (relay), staged updates
//! and their veto (locator), revocation, leases and the sync blob
//! (devices), and logging of dropped content (content).

use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha512};
use stillpost_client::protocol::{DepositRequest, FetchRequest};
use stillpost_client::transport::{DepositAck, FetchResponse, Transport};
use stillpost_client::{Client, Config, HttpTransport, RootAuthority};

type R<T> = Result<T, stillpost_client::client::Error>;

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&[0x6c; 153])
        .unwrap()
        .with_merge_delay(0);
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    url
}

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

/// Records every deposited body's length, otherwise the real relay.
struct Recording(HttpTransport, Arc<Mutex<Vec<usize>>>);

impl Transport for Recording {
    fn deposit(&self, req: &DepositRequest, cap: &[u8]) -> R<DepositAck> {
        self.1.lock().unwrap().push(req.envelope.body.len());
        self.0.deposit(req, cap)
    }
    fn fetch(&self, req: &FetchRequest, cap: &[u8]) -> R<FetchResponse> {
        self.0.fetch(req, cap)
    }
    fn ack(&self, t: &[u8; 32], cap: &[u8], seq: u64) -> R<()> {
        self.0.ack(t, cap, seq)
    }
    fn prekey_count(&self, cap: &[u8]) -> R<u64> {
        self.0.prekey_count(cap)
    }
    fn mailbox_delete(&self, t: &[u8; 32], cap: &[u8]) -> R<()> {
        self.0.mailbox_delete(t, cap)
    }
    fn capability_issue(&self, t: &[u8; 32], s: u64, e: u64, h: &[u8; 32], c: &[u8]) -> R<()> {
        self.0.capability_issue(t, s, e, h, c)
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
    fn locator_publish(
        &self,
        r: &stillpost_client::protocol::LocatorRecord,
    ) -> R<stillpost_client::protocol::LocatorPublishResponse> {
        self.0.locator_publish(r)
    }
    fn home_key(&self) -> R<Vec<u8>> {
        self.0.home_key()
    }
}

const BUCKETS: [usize; 7] = [256, 1024, 4096, 16_384, 65_536, 262_144, 1_048_576];

fn on_bucket(len: usize) -> bool {
    BUCKETS.iter().any(|b| *b >= len && *b - len <= 2)
}

#[tokio::test(flavor = "multi_thread")]
async fn envelopes_fill_their_buckets_and_first_messages_use_the_spool() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let t = Recording(HttpTransport::new(&url), sizes.clone());
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x71);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x72);
        // Bob publishes a full spool; Alice's first message uses one key.
        let published = bob.my_locator_record().unwrap().intro_key.one_time.len();
        assert_eq!(published, stillpost_client::client::SPOOL_SIZE);
        assert!(bob.spool_warning().is_none());
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        let got = bob.receive_intro(&HttpTransport::new(&url)).unwrap();
        assert_eq!(got.len(), 1, "Bob opened it with a one-time key");
        assert_eq!(bob.spool.iter().filter(|e| e.2.is_some()).count(), 1);
        // Replies and long messages are padded too.
        let bob_id = bob.account_id().unwrap();
        let ad = alice.device_capability().unwrap();
        alice
            .receive_from(&bob_id, &HttpTransport::new(&url), &ad)
            .unwrap();
        let cap = alice.peer_deposit_capability(&bob_id).unwrap();
        alice.send_text(&bob_id, "short", &t, &cap).unwrap();
        alice
            .send_text(&bob_id, &"x".repeat(3000), &t, &cap)
            .unwrap();
        let sizes = sizes.lock().unwrap().clone();
        assert!(sizes.len() >= 3);
        for s in sizes {
            assert!(on_bucket(s), "a {s}-byte body is not on a bucket");
        }
        // The spool refills when low.
        assert!(!bob.spool_low());
        for e in bob.spool.iter_mut().take(4) {
            e.2 = Some(1);
        }
        assert!(bob.spool_low());
        bob.refill_spool(None, &HttpTransport::new(&url)).unwrap();
        let record = bob.my_locator_record().unwrap();
        assert_eq!(
            record.intro_key.one_time.len(),
            stillpost_client::client::SPOOL_SIZE
        );
        assert!(!bob.spool_low());
        // Republishing kept the contact code.
        alice
            .lookup(&bob.contact_code().unwrap(), &HttpTransport::new(&url))
            .unwrap();
    });
}

/// A home that signs a second, different envelope at the sequence of
/// the first: equivocation, with genuine signatures under the home key.
struct Equivocating(HttpTransport, Arc<Mutex<Option<u64>>>);

impl Transport for Equivocating {
    fn deposit(&self, req: &DepositRequest, cap: &[u8]) -> R<DepositAck> {
        let ack = self.0.deposit(req, cap)?;
        let mut first = self.1.lock().unwrap();
        let Some(seq) = *first else {
            *first = Some(ack.seq);
            return Ok(ack);
        };
        let sk =
            stillpost_client::protocol::crypto::RootSecretKey::from_seed(&[0x6c; 153]).unwrap();
        let mut home_id = [0u8; 32];
        home_id.copy_from_slice(&Sha512::digest(sk.public().to_bytes())[..32]);
        let input = stillpost_client::protocol::ack_input(
            &home_id,
            seq,
            &req.envelope.body,
            ack.time_bucket,
            &req.mailbox_token,
        )
        .unwrap();
        Ok(DepositAck {
            seq,
            sig: stillpost_client::protocol::crypto::root_sign(&sk, &input),
            time_bucket: ack.time_bucket,
        })
    }
    fn fetch(&self, req: &FetchRequest, cap: &[u8]) -> R<FetchResponse> {
        self.0.fetch(req, cap)
    }
    fn ack(&self, t: &[u8; 32], cap: &[u8], seq: u64) -> R<()> {
        self.0.ack(t, cap, seq)
    }
    fn prekey_count(&self, cap: &[u8]) -> R<u64> {
        self.0.prekey_count(cap)
    }
    fn mailbox_delete(&self, t: &[u8; 32], cap: &[u8]) -> R<()> {
        self.0.mailbox_delete(t, cap)
    }
    fn home_key(&self) -> R<Vec<u8>> {
        self.0.home_key()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_receipts_that_disagree_break_the_home() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let real = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x73);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x74);
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &real)
            .unwrap();
        bob.receive_intro(&real).unwrap();
        let bob_id = bob.account_id().unwrap();
        let ad = alice.device_capability().unwrap();
        alice.receive_from(&bob_id, &real, &ad).unwrap();
        let cap = alice.peer_deposit_capability(&bob_id).unwrap();
        let ev = Equivocating(HttpTransport::new(&url), Arc::new(Mutex::new(None)));
        alice.send_text(&bob_id, "one", &ev, &cap).unwrap();
        let err = alice.send_text(&bob_id, "two", &ev, &cap).unwrap_err();
        assert!(err.to_string().contains("equivocat"), "{err}");
        assert_eq!(alice.broken_homes.len(), 1, "the home's key is broken");
        // Refused loudly from then on, even when it behaves.
        let err = alice.send_text(&bob_id, "three", &real, &cap).unwrap_err();
        assert!(err.to_string().contains("equivocation"), "{err}");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_change_another_device_made_is_vetoed() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut phone, _) = account(&url, &dirs[0], "phone", 0x75);
        let payload = phone.pair_offer().unwrap();
        let pending =
            Client::pair_join(Config::new(dirs[1].path().join("s"), "laptop"), &payload).unwrap();
        phone.pair_accept(None, &t).unwrap();
        let mut laptop = pending.finish().unwrap();
        // The laptop, without the root key, adds a home: a change of homes
        // by a device is staged.
        let mut record = laptop.my_locator_record().unwrap();
        let mut extra = record.homes[0].clone();
        extra.home_id = [0x99; 32];
        extra.url = "https://other.example".into();
        record.homes.push(extra);
        let staged = laptop
            .locator_by_device(record.version + 1, record.homes.clone())
            .unwrap();
        assert!(
            staged.effective_time.is_some(),
            "a device-signed change of homes is staged"
        );
        laptop.publish_locator(&t).unwrap();
        // The laptop reports its own change as pending.
        let own = laptop.check_own_record(None, &t).unwrap().unwrap();
        assert!(own.contains("pending"), "{own}");
        // The phone did not author it: it vetoes automatically.
        let line = phone.check_own_record(None, &t).unwrap().unwrap();
        assert!(line.contains("vetoed"), "{line}");
        let after = phone.lookup(&phone.contact_code().unwrap(), &t).unwrap();
        assert!(
            after.staged.is_none(),
            "the veto supersedes the staged record"
        );
        assert_eq!(after.record.homes.len(), 1);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_leases_and_the_sync_blob() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut phone, authority) = account(&url, &dirs[0], "phone", 0x76);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x77);
        phone
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        bob.receive_intro(&t).unwrap();
        let bob_id = bob.account_id().unwrap();
        let pd = phone.device_capability().unwrap();
        phone.receive_from(&bob_id, &t, &pd).unwrap();
        let payload = phone.pair_offer().unwrap();
        let pending =
            Client::pair_join(Config::new(dirs[2].path().join("s"), "laptop"), &payload).unwrap();
        let laptop_id = phone.pair_accept(Some(&authority), &t).unwrap();
        let mut laptop = pending.finish().unwrap();
        phone.receive_intro(&t).unwrap();
        // The laptop announced its PSK mailbox as it finished; the phone
        // learns it by polling that session, as its poll loop does.
        let pd = phone.device_capability().unwrap();
        phone
            .receive_from(&phone.account_id().unwrap(), &t, &pd)
            .unwrap();

        // Leases: a device cannot renew itself; the phone renews the
        // laptop. Nothing is due for a fresh 30-day lease.
        assert!(laptop.lease_warning().is_none());
        let me = laptop.identity.device_bytes().unwrap();
        assert!(laptop.renew_device(&me, None, &t).is_err());
        phone
            .renew_device(&laptop_id, Some(&authority), &t)
            .unwrap();

        // The sync blob round-trips through the homes; an older one is
        // not taken again.
        let ld = laptop.device_capability().unwrap();
        laptop
            .receive_from(&phone.account_id().unwrap(), &t, &ld)
            .unwrap();
        assert!(phone.push_sync().unwrap(), "the phone stores its blob");
        let v = laptop.pull_sync().unwrap();
        assert_eq!(v, Some(1), "the laptop takes version 1");
        assert_eq!(laptop.pull_sync().unwrap(), None, "and not again");

        // Retire the laptop: it leaves the roster, its session ends, the
        // sync secret rotates away from it, and it is told.
        let old_secret = phone.sync_secret().unwrap();
        phone
            .remove_device(&laptop_id, false, Some(&authority), &t)
            .unwrap();
        assert_ne!(phone.sync_secret().unwrap(), old_secret);
        let record = phone.my_locator_record().unwrap();
        assert!(!record.devices.contains(&laptop_id));
        let entry = record
            .roster
            .devices
            .iter()
            .find(|d| d.device_id == laptop_id)
            .unwrap();
        assert_eq!(
            entry.status,
            stillpost_client::protocol::identity::device_status::RETIRED
        );
        laptop.receive_own(&t).unwrap();
        assert!(laptop.revoked, "the laptop learned it was retired");
        assert!(laptop.notices.iter().any(|n| n.contains("retired")));
        assert!(
            laptop
                .send_text(&bob_id, "still here", &t, &[0u8; 32])
                .is_err(),
            "a revoked device sends nothing"
        );

        // A compromised device: a third device, revoked with a wipe.
        let payload = phone.pair_offer().unwrap();
        let pending =
            Client::pair_join(Config::new(dirs[3].path().join("s"), "tablet"), &payload).unwrap();
        let tablet_id = phone.pair_accept(Some(&authority), &t).unwrap();
        let mut tablet = pending.finish().unwrap();
        phone.receive_intro(&t).unwrap();
        let pd = phone.device_capability().unwrap();
        phone
            .receive_from(&phone.account_id().unwrap(), &t, &pd)
            .unwrap();
        let td = tablet.device_capability().unwrap();
        tablet
            .receive_from(&phone.account_id().unwrap(), &t, &td)
            .unwrap();
        phone
            .remove_device(&tablet_id, true, Some(&authority), &t)
            .unwrap();
        tablet.receive_own(&t).unwrap();
        assert!(
            tablet.revoked && tablet.sessions.is_empty(),
            "the tablet wiped itself"
        );
        let entry = phone
            .my_locator_record()
            .unwrap()
            .roster
            .devices
            .into_iter()
            .find(|d| d.device_id == tablet_id)
            .unwrap();
        assert_eq!(
            entry.status,
            stillpost_client::protocol::identity::device_status::REVOKED
        );
        // Bob's session with the phone was rekeyed: his next read heals.
        let bd = bob.device_capability().unwrap();
        bob.receive_from(&phone.account_id().unwrap(), &t, &bd)
            .unwrap();
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rekey_is_sent_when_the_day_limit_passes() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x78);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x79);
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        bob.receive_intro(&t).unwrap();
        assert_eq!(alice.heal_due(&t).unwrap(), 0, "nothing is due yet");
        let ad = alice.device_capability().unwrap();
        alice
            .receive_from(&bob.account_id().unwrap(), &t, &ad)
            .unwrap();
        // Age the session past the day limit with nothing else to send:
        // the timer alone has to rekey it.
        for s in alice.sessions.values_mut() {
            s.last_rekey_at -= 8 * 86_400;
        }
        assert_eq!(alice.heal_due(&t).unwrap(), 1, "the timer sends one rekey");
        assert_eq!(alice.heal_due(&t).unwrap(), 0, "and resets");
        let bd = bob.device_capability().unwrap();
        bob.receive_from(&alice.account_id().unwrap(), &t, &bd)
            .unwrap();
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_reaches_the_sender_and_matches_its_log() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x7a);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x7b);
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        bob.receive_intro(&t).unwrap();
        let alice_id = alice.account_id().unwrap();
        let bob_id = bob.account_id().unwrap();
        let ad = alice.device_capability().unwrap();
        alice.receive_from(&bob_id, &t, &ad).unwrap();
        let cap = alice.peer_deposit_capability(&bob_id).unwrap();
        alice
            .send_text(&bob_id, "something awful", &t, &cap)
            .unwrap();
        let bd = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &bd).unwrap();
        let index = bob
            .messages
            .iter()
            .position(|m| m.text().as_deref() == Some("something awful"))
            .unwrap();
        assert!(!bob.messages[index].envelope_hash.is_empty());
        bob.report_message(index, &t).unwrap();
        // A message Bob sent himself cannot be reported.
        let own = bob.messages.iter().position(|m| m.direction == "out");
        if let Some(i) = own {
            assert!(bob.report_message(i, &t).is_err());
        }
        alice.receive_from(&bob_id, &t, &ad).unwrap();
        assert!(
            alice
                .notices
                .iter()
                .any(|n| n.contains("reports a message this device sent")),
            "{:?}",
            alice.notices
        );
        // A wake-up with data is logged as a violation.
        alice.take_wakeup(b"");
        assert!(alice.protocol_log.iter().all(|l| !l.contains("wake-up")));
        alice.take_wakeup(b"sender=bob");
        assert!(alice.protocol_log.iter().any(|l| l.contains("wake-up")));
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_429_is_not_retried_before_retry_after() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = axum::Router::new().route(
        "/pamp/v1/home-key",
        axum::routing::get(move || {
            h.fetch_add(1, Ordering::SeqCst);
            async {
                (
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    [("Retry-After", "2")],
                    "",
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        assert!(t.home_key().is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Another transport to the same home waits too.
        let err = HttpTransport::new(&url).home_key().unwrap_err();
        assert!(err.to_string().contains("retry after"), "{err}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "no request before Retry-After"
        );
        std::thread::sleep(std::time::Duration::from_millis(2100));
        assert!(t.home_key().is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 2, "asked again after the wait");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_names_its_scheme_and_counter_and_gets_a_reply() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x7c);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x7d);
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        bob.receive_intro(&t).unwrap();
        let alice_id = alice.account_id().unwrap();
        let bob_id = bob.account_id().unwrap();
        let ad = alice.device_capability().unwrap();
        alice.receive_from(&bob_id, &t, &ad).unwrap();
        let bob_dev = alice.peer_devices(&bob_id)[0];
        let cap = alice.peer_device_capability(&bob_dev).unwrap();
        let (_, base) = alice.call_offer(&bob_dev, "v=0", &[], 0, &t, &cap).unwrap();
        let bd = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &bd).unwrap();
        let offer = bob
            .call_signals()
            .into_iter()
            .find(|c| c.action == 0)
            .unwrap();
        assert_eq!(offer.media_scheme, Some(0), "field 4 present");
        assert!(
            offer.chain_counter.is_some(),
            "field 5 present in a 1:1 offer"
        );
        let alice_dev = bob.peer_devices(&alice_id)[0];
        assert_eq!(
            bob.call_base(&alice_dev).unwrap().0,
            base.0,
            "both derive one base"
        );
        assert_eq!(bob.pending_offers.len(), 1);
        assert_eq!(bob.decline_pending_calls(&t), 1);
        assert!(bob.pending_offers.is_empty());
        alice.receive_from(&bob_id, &t, &ad).unwrap();
        assert!(
            alice.call_signals().iter().any(|c| c.action == 3),
            "a hangup came back"
        );
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_revokes_the_lost_device() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (authority, phrase) = RootAuthority::generate().unwrap();
        let mut lost = Client::join(
            Config::new(dirs[0].path().join("store"), "lost").with_home(&url),
            &authority,
        )
        .unwrap();
        let mut home_id = [0u8; 32];
        home_id.copy_from_slice(&Sha512::digest(t.home_key().unwrap())[..32]);
        let home = stillpost_client::protocol::HomeEntry {
            url: url.clone(),
            home_id,
            bearer_profile: 1,
            turn_url: String::new(),
            intro_mailbox_token: [0x7e; 32],
        };
        lost.locator(&authority, 1, home).unwrap();
        lost.register_intro_mailbox(&t).unwrap();
        lost.publish_locator(&t).unwrap();
        let lost_id = lost.identity.device_bytes().unwrap();
        // The phone is lost; the phrase restores the account elsewhere.
        let (mut fresh, auth2) = Client::recover(
            Config::new(dirs[1].path().join("store"), "fresh").with_home(&url),
            &phrase,
        )
        .unwrap();
        assert_eq!(fresh.recover_account(&auth2, &t).unwrap(), 1);
        let record = fresh.my_locator_record().unwrap();
        let entry = record
            .roster
            .devices
            .iter()
            .find(|d| d.device_id == lost_id)
            .unwrap();
        assert_eq!(
            entry.status,
            stillpost_client::protocol::identity::device_status::REVOKED
        );
        assert!(!record.devices.contains(&lost_id));
        // Others reach the recovered account through the log.
        let (mut bob, _) = account(&url, &dirs[2], "bob", 0x7f);
        let found = bob.lookup(&fresh.contact_code().unwrap(), &t).unwrap();
        assert_eq!(found.record.version, record.version);
        bob.first_contact(&fresh.contact_code().unwrap(), "welcome back", &t)
            .unwrap();
        assert_eq!(fresh.receive_intro(&t).unwrap().len(), 1);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_crossing_in_flight_keep_the_session() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x8d);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x8e);
        alice
            .first_contact(&bob.contact_code().unwrap(), "hi", &t)
            .unwrap();
        bob.receive_intro(&t).unwrap();
        let (a_id, b_id) = (alice.account_id().unwrap(), bob.account_id().unwrap());
        let (ad, bd) = (
            alice.device_capability().unwrap(),
            bob.device_capability().unwrap(),
        );
        alice.receive_from(&b_id, &t, &ad).unwrap();
        bob.receive_from(&a_id, &t, &bd).unwrap();
        // Both write at once, three times over, before either reads:
        // each direction has its own chain, so nothing collides.
        for round in 0..3 {
            let ca = alice.peer_deposit_capability(&b_id).unwrap();
            let cb = bob.peer_deposit_capability(&a_id).unwrap();
            alice
                .send_text(&b_id, &format!("alice {round}"), &t, &ca)
                .unwrap();
            bob.send_text(&a_id, &format!("bob {round}"), &t, &cb)
                .unwrap();
            assert_eq!(
                bob.receive_from(&a_id, &t, &bd).unwrap(),
                vec![format!("alice {round}")]
            );
            assert_eq!(
                alice.receive_from(&b_id, &t, &ad).unwrap(),
                vec![format!("bob {round}")]
            );
        }
        assert!(alice.protocol_log.is_empty(), "{:?}", alice.protocol_log);
        assert!(bob.protocol_log.is_empty(), "{:?}", bob.protocol_log);
    });
}
