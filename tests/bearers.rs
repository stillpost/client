//! The offline bearers of -00, driven end to end against a real relay
//! for session setup and then with no home in the picture at all:
//! envelope files handed over as files, BLE across a loopback link
//! with rotating hints, and LoRa fragments under a duty cycle.

use sha2::{Digest, Sha512};
use stillpost_client::ble::{BleLoopback, BleRadio, QUEUE_TTL_SECS, TYPING_MIN_SECS};
use stillpost_client::client::AccountId;
use stillpost_client::client::{Error, PeerDevice};
use stillpost_client::lora::{
    DutyCycle, LoraLink, LoraLoopback, LoraRadio, LoraReassembler, MAX_FRAME, MIN_FRAME,
};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport, RootAuthority};

type R<T> = Result<T, Error>;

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

/// Makes `a` and `b` contacts with sessions both ways, so either can
/// send first over an offline bearer.
fn meet(a: &mut Client, b: &mut Client, url: &str) {
    let t = HttpTransport::new(url);
    let b_id = b.account_id().unwrap();
    let a_id = a.account_id().unwrap();
    a.first_contact(&b.contact_code().unwrap(), "hello", &t)
        .unwrap();
    b.receive_intro(&t).unwrap();
    let bd = b.device_capability().unwrap();
    b.receive_from(&a_id, &t, &bd).unwrap();
    let ad = a.device_capability().unwrap();
    a.receive_from(&b_id, &t, &ad).unwrap();
    // Both hold both BLE secrets after one first contact: b's came
    // with the reply, a's once that reply named a capability.
    b.receive_from(&a_id, &t, &bd).unwrap();
    assert!(a.peer_ble_secrets.contains_key(&hex(&b_id)));
    assert!(b.peer_ble_secrets.contains_key(&hex(&a_id)));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_envelope_file_hands_a_message_over() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x81);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x82);
        let (mut carol, _) = account(&url, &dirs[2], "carol", 0x83);
        meet(&mut alice, &mut bob, &url);
        meet(&mut alice, &mut carol, &url);
        let path = dirs[0].path().join("handoff.pamp");
        let real = alice
            .write_message_file(
                &[bob.account_id().unwrap(), carol.account_id().unwrap()],
                "across the table",
                &path,
                3,
            )
            .unwrap();
        assert_eq!(real, 2, "one entry per recipient device session");
        // Each recipient takes its own entry; the rest is skipped and
        // logged, and the file stays where it is.
        let got = bob.read_message_file(&path).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "across the table");
        assert!(path.exists(), "reading never deletes the file");
        let logged: usize = bob
            .protocol_log
            .iter()
            .filter(|l| l.contains("an entry skipped"))
            .count();
        assert!(
            logged >= 3,
            "the dummy and other entries are logged: {logged}"
        );
        assert!(
            bob.protocol_log
                .iter()
                .any(|l| l.contains("written by a device of")),
            "the container's signature names the writer"
        );
        let got = carol.read_message_file(&path).unwrap();
        assert_eq!(got.len(), 1);
        // Reading the same file again delivers nothing new: the replay
        // rules discard what the sessions already took.
        let again = bob.read_message_file(&path).unwrap();
        assert!(again.is_empty(), "{again:?}");
        let _ = t;
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn ble_queues_for_a_peer_and_delivers_on_its_hint() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x84);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x85);
        meet(&mut alice, &mut bob, &url);
        let bob_id = bob.account_id().unwrap();
        let alice_dev = bob.peer_devices(&alice.account_id().unwrap())[0].clone();
        let bob_dev = alice.peer_devices(&bob_id)[0].clone();
        let hint = bob.ble_hint().unwrap();
        let (mut radio_a, mut radio_b) = BleLoopback::pair(&alice_dev.key(), &bob_dev.key());
        // Bob is not in range: the envelope waits in the queue.
        alice
            .send_ble_text(&bob_id, "across the table", &mut radio_a)
            .unwrap();
        assert!(!alice.ble_queue.is_empty(), "queued for the absent peer");
        // His advertisement appears, with the rotating hint, and Alice
        // recognises the contact behind it.
        radio_b.advertise(hint);
        let seen = alice.ble_recognise(&radio_a.hints());
        assert!(seen.contains(&bob_id), "the hint names the contact");
        // Delivery: 182-byte chunks, no header; Bob appends until the
        // bytes form one envelope, then acknowledges.
        alice.ble_deliver(&mut radio_a).unwrap();
        let got = bob.ble_receive(&alice_dev, &mut radio_b).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "across the table");
        // The acknowledgement lets Alice drop the envelope.
        alice.ble_deliver(&mut radio_a).unwrap();
        assert!(alice.ble_queue.is_empty(), "the ack emptied the queue");
        // A typing indicator goes out at most once per 30 seconds.
        alice.send_ble(&bob_id, 13, &[], &mut radio_a).unwrap();
        let err = alice.send_ble(&bob_id, 13, &[], &mut radio_a).unwrap_err();
        assert!(
            err.to_string().contains(&TYPING_MIN_SECS.to_string()),
            "{err}"
        );
        // The queue's TTL: an envelope older than 7 days is dropped.
        alice
            .ble_queue
            .get_mut(&bob_dev.key())
            .unwrap()
            .push(("0".repeat(64), "00".repeat(20), 1));
        alice.ble_deliver(&mut radio_a).unwrap();
        let queue = alice.ble_queue.get(&bob_dev.key());
        assert!(
            queue.is_none_or(|q| q.iter().all(|(_, _, at)| *at > QUEUE_TTL_SECS)),
            "the expired envelope was dropped"
        );
        // The frame is 182 bytes, whatever the link negotiated.
        let chunks = pamp::fragment::fragment_ble(&vec![7u8; 300]);
        assert!(chunks.iter().all(|c| c.len() <= 182));
        assert_eq!(stillpost_client::ble::FRAME, 182);
    });
}

/// A radio that hands back fixed bytes once, for feeding the same
/// fragments in twice.
struct OneShot(Vec<Vec<u8>>);

impl LoraRadio for OneShot {
    fn transmit(&mut self, _bytes: &[u8]) -> R<()> {
        Ok(())
    }
    fn receive(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.0)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lora_fragments_under_a_duty_cycle() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x86);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x87);
        let (carol, _) = account(&url, &dirs[2], "carol", 0x88);
        meet(&mut alice, &mut bob, &url);
        let bob_id = bob.account_id().unwrap();
        // The link configuration is agreed out of band; the frame is
        // 51 to 222 bytes.
        let link = LoraLink::new(222, 868_000_000, 7, 125_000, 0x12).unwrap();
        assert!(LoraLink::new(50, 868_000_000, 7, 125_000, 0x12).is_err());
        assert!(LoraLink::new(223, 868_000_000, 7, 125_000, 0x12).is_err());
        assert!(LoraLink::new(222, 868_000_000, 13, 125_000, 0x12).is_err());
        assert!(LoraLink::new(222, 868_000_000, 7, 127_000, 0x12).is_err());
        let (MIN, MAX) = (MIN_FRAME, MAX_FRAME);
        assert_eq!((MIN, MAX), (51, 222));
        // The airtime estimate is the duty tracker's input.
        let toa = link.airtime_seconds(51);
        assert!((0.005..0.5).contains(&toa), "SF7/125kHz 51B: {toa}s");
        let mut duty = DutyCycle::new(0.01);
        let (mut radio_a, mut radio_b) = LoraLoopback::pair();
        // No session with carol: LoRa carries no first contact.
        let err = alice
            .send_lora_text(
                &carol.account_id().unwrap(),
                "no",
                &link,
                &mut duty,
                &mut radio_a,
            )
            .unwrap_err();
        assert!(err.to_string().contains("no first contact"), "{err}");
        // Typing indicators never travel this bearer.
        let err = alice
            .send_lora(&bob_id, 13, &[], &link, &mut duty, &mut radio_a)
            .unwrap_err();
        assert!(err.to_string().contains("typing"), "{err}");
        // A real send: fragments no larger than the frame.
        let n = alice
            .send_lora_text(&bob_id, "long range", &link, &mut duty, &mut radio_a)
            .unwrap();
        assert_eq!(n, 1);
        let raw = radio_b.receive();
        assert!(!raw.is_empty());
        assert!(raw.iter().all(|f| f.len() <= 222));
        let mut reassembler = LoraReassembler::new(1800);
        let mut one = OneShot(raw.clone());
        let got = bob.lora_receive(&mut reassembler, &mut one).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "long range");
        // The same fragments again: the replay rules discard the
        // duplicate envelope.
        let mut one = OneShot(raw);
        let again = bob.lora_receive(&mut reassembler, &mut one).unwrap();
        assert!(again.is_empty(), "{again:?}");
        // A zero duty limit refuses everything: the client must not
        // transmit past the limit.
        let mut duty0 = DutyCycle::new(0.0);
        let (mut radio_a2, _radio_b2) = LoraLoopback::pair();
        let err = alice
            .send_lora_text(&bob_id, "no airtime", &link, &mut duty0, &mut radio_a2)
            .unwrap_err();
        assert!(err.to_string().contains("duty"), "{err}");
        // The reassembler keeps the first copy of a fragment and
        // discards repeats.
        let set = [3u8; 16];
        let frag = pamp::Fragment {
            set_id: set,
            seq: 0,
            total: 2,
            body: b"first".to_vec(),
        };
        let mut re = LoraReassembler::new(1800);
        assert!(re.push(100, &frag).is_none());
        assert!(re.push(100, &frag).is_none(), "a repeat is discarded");
        let done = re.push(
            100,
            &pamp::Fragment {
                set_id: set,
                seq: 1,
                total: 2,
                body: b"copy".to_vec(),
            },
        );
        assert_eq!(done.unwrap(), b"firstcopy");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_pairs_by_envelope_files_and_by_ble_envelopes() {
    use stillpost_client::pairing::{OfflineChannel, pairing_keys};
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut phone, authority) = account(&url, &dirs[0], "phone", 0x89);
        // Envelope files: three hand-offs, and the pairing mailbox at
        // the home is never used.
        let phone_side = OfflineChannel::new();
        let code = phone.pair_offer_via(&phone_side, &url, None).unwrap();
        let keys = pairing_keys(&code).unwrap();
        let bundle_file = dirs[0].path().join("bundle.pamp");
        Client::write_envelope_file(&bundle_file, &phone_side.to_file(&keys).unwrap()).unwrap();
        let laptop_side = OfflineChannel::new();
        laptop_side.from_file(&keys, &Client::read_envelope_file(&bundle_file).unwrap());
        let pending = Client::pair_join_via(
            Config::new(dirs[1].path().join("s"), "laptop"),
            &code,
            &laptop_side,
        )
        .unwrap();
        let hello_file = dirs[1].path().join("hello.pamp");
        Client::write_envelope_file(&hello_file, &laptop_side.to_file(&keys).unwrap()).unwrap();
        phone_side.from_file(&keys, &Client::read_envelope_file(&hello_file).unwrap());
        let laptop_id = phone
            .pair_accept_via(Some(&authority), Some(&t), &phone_side)
            .unwrap();
        let grant_file = dirs[0].path().join("grant.pamp");
        Client::write_envelope_file(&grant_file, &phone_side.to_file(&keys).unwrap()).unwrap();
        laptop_side.from_file(&keys, &Client::read_envelope_file(&grant_file).unwrap());
        let laptop = pending.try_finish_via(&laptop_side).unwrap().ok().unwrap();
        assert_eq!(laptop.account_id().unwrap(), phone.account_id().unwrap());
        assert!(
            phone
                .my_locator_record()
                .unwrap()
                .devices
                .contains(&laptop_id)
        );

        // BLE: the same items as envelopes on the link. Neither side
        // has a device identity for the other yet, so the link is
        // addressed by placeholder keys.
        let phone_side = OfflineChannel::new();
        let code = phone.pair_offer_via(&phone_side, &url, None).unwrap();
        let keys = pairing_keys(&code).unwrap();
        let tablet_side = OfflineChannel::new();
        let phone_pd = PeerDevice::new([1u8; 48], [1u8; 16]);
        let tablet_pd = PeerDevice::new([2u8; 48], [2u8; 16]);
        let (mut ra, mut rb) = BleLoopback::pair(&phone_pd.key(), &tablet_pd.key());
        fn carry(
            from: &mut BleLoopback,
            to: &mut BleLoopback,
            target: &PeerDevice,
            items: Vec<Vec<u8>>,
        ) -> Vec<Vec<u8>> {
            for e in &items {
                from.deposit(
                    target,
                    &stillpost_client::protocol::fragment::fragment_ble(e),
                )
                .unwrap();
            }
            let bytes: Vec<u8> = to.fetch(target).unwrap().concat();
            // Envelopes are self-delimiting CBOR items: split them back.
            let mut out = Vec::new();
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                let mut n = 1;
                while stillpost_client::protocol::Envelope::decode(&rest[..n]).is_err() {
                    n += 1;
                }
                out.push(rest[..n].to_vec());
                rest = &rest[n..];
            }
            out
        }
        let env = carry(
            &mut ra,
            &mut rb,
            &tablet_pd,
            phone_side.to_envelopes(&keys).unwrap(),
        );
        tablet_side.from_envelopes(&keys, &env);
        let pending = Client::pair_join_via(
            Config::new(dirs[2].path().join("s"), "tablet"),
            &code,
            &tablet_side,
        )
        .unwrap();
        let env = carry(
            &mut rb,
            &mut ra,
            &phone_pd,
            tablet_side.to_envelopes(&keys).unwrap(),
        );
        phone_side.from_envelopes(&keys, &env);
        phone
            .pair_accept_via(Some(&authority), Some(&t), &phone_side)
            .unwrap();
        let env = carry(
            &mut ra,
            &mut rb,
            &tablet_pd,
            phone_side.to_envelopes(&keys).unwrap(),
        );
        tablet_side.from_envelopes(&keys, &env);
        let tablet = pending.finish_via(&tablet_side).unwrap();
        assert_eq!(tablet.account_id().unwrap(), phone.account_id().unwrap());
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_travels_by_file_and_by_ble() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x8a);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x8b);
        let (mut carol, _) = account(&url, &dirs[2], "carol", 0x8c);
        // Alice holds Bob's record and code from an earlier lookup; the
        // first message then needs no home.
        let bob_code = bob.contact_code().unwrap();
        let bob_record = alice.lookup(&bob_code, &t).unwrap().record;
        let path = dirs[0].path().join("first.pamp");
        let n = alice
            .write_first_contact_file(&bob_record, &bob_code, "met you at the station", &path)
            .unwrap();
        assert_eq!(n, 1);
        let got = bob.read_message_file(&path).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "met you at the station");
        // And the reply comes back the same way, on the new session.
        let alice_id = alice.account_id().unwrap();
        let reply = dirs[1].path().join("reply.pamp");
        bob.write_message_file(&[alice_id], "glad you wrote", &reply, 0)
            .unwrap();
        let got = alice.read_message_file(&reply).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "glad you wrote");

        // BLE: Carol hands Bob a first message across the table.
        let carol_dev = PeerDevice::new(carol.account_id().unwrap(), [0u8; 16]);
        let bob_dev = PeerDevice::new(
            bob.account_id().unwrap(),
            bob_record.roster.devices[0].device_id,
        );
        let (mut rc, mut rb) = BleLoopback::pair(&carol_dev.key(), &bob_dev.key());
        rb.advertise([9u8; 8]);
        let bob_record = carol.lookup(&bob_code, &t).unwrap().record;
        carol
            .send_ble_first(
                &bob_record,
                &bob_code,
                "hello from across the table",
                &mut rc,
            )
            .unwrap();
        let got = bob.ble_receive(&carol_dev, &mut rb).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "hello from across the table");
        carol.ble_deliver(&mut rc).unwrap();
        assert!(carol.ble_queue.is_empty(), "acknowledged and dropped");
    });
}
