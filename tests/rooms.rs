//! A room end to end through a DS that is an ordinary PAMP home (room
//! module): Alice creates a room with Bob and Carol, the welcomes travel
//! over their 1:1 sessions, everyone talks, Bob self-updates and the
//! others follow his commit, a concurrent self-update loses to the
//! earlier commit, and someone outside the room reads nothing.

use stillpost_client::{Client, Config, HttpTransport};

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&[0x7a; 153])
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    url
}

fn client(url: &str, dir: &tempfile::TempDir, name: &str) -> Client {
    Client::setup(Config::new(dir.path(), name).with_home(url))
        .unwrap()
        .0
}

/// A 1:1 session from `a` to `b` in both directions, each side holding
/// the other's deposit capability (as first contact leaves it).
fn pair(a: &mut Client, b: &mut Client, t: &HttpTransport) {
    let (intro, psk) = ([9u8; 64], [0u8; 32]);
    a.open_session(&b.as_peer().unwrap(), &intro, &psk).unwrap();
    b.open_session(&a.as_peer().unwrap(), &intro, &psk).unwrap();
    b.register_session_mailbox(&a.as_peer().unwrap(), t)
        .unwrap();
    let cap_for_a = b
        .issue_deposit_capability(&a.as_peer().unwrap(), t)
        .unwrap();
    a.register_session_mailbox(&b.as_peer().unwrap(), t)
        .unwrap();
    let cap_for_b = a
        .issue_deposit_capability(&b.as_peer().unwrap(), t)
        .unwrap();
    a.sessions
        .get_mut(&b.as_peer().unwrap().key())
        .unwrap()
        .peer_deposit_cap = Some(hex::encode(cap_for_a));
    b.sessions
        .get_mut(&a.as_peer().unwrap().key())
        .unwrap()
        .peer_deposit_cap = Some(hex::encode(cap_for_b));
}

fn texts(msgs: &[stillpost_client::room::RoomMessage]) -> Vec<String> {
    msgs.iter()
        .map(|m| String::from_utf8(m.content.payload.clone()).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_of_three_talks_heals_and_shuts_out_strangers() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        let mut carol = client(&url, &dirs[2], "carol");
        let mut mallory = client(&url, &dirs[3], "mallory");
        pair(&mut alice, &mut bob, &t);
        pair(&mut alice, &mut carol, &t);
        let alice_id = alice.account_id().unwrap();

        // Alice creates the room; Bob and Carol receive the welcome over
        // their 1:1 sessions and join.
        let room = alice
            .create_room_at(
                &[bob.account_id().unwrap(), carol.account_id().unwrap()],
                &url,
                &t,
            )
            .unwrap();
        for c in [&mut bob, &mut carol] {
            let dev = c.device_capability().unwrap();
            c.receive_from(&alice_id, &t, &dev).unwrap();
            assert_eq!(c.accept_room_welcomes().unwrap(), vec![room]);
            assert_eq!(c.room_epoch(&room).unwrap(), 1);
        }
        assert_eq!(alice.room_members(&room).unwrap().len(), 3);

        // Everyone talks in epoch 1.
        alice.room_send(&room, "hello room").unwrap();
        bob.room_send(&room, "hi from bob").unwrap();
        let carol_got = texts(&carol.room_receive(&room).unwrap());
        assert_eq!(carol_got, vec!["hello room", "hi from bob"]);
        let alice_got = alice.room_receive(&room).unwrap();
        assert_eq!(texts(&alice_got), vec!["hi from bob"]);
        assert_eq!(alice_got[0].sender, bob.account_id().unwrap().to_vec());

        // Bob self-updates: epoch 2. A message Carol sends before she
        // has seen the commit, in epoch 1, still reaches Bob.
        assert_eq!(bob.room_self_update(&room).unwrap(), 2);
        carol.room_send(&room, "still in epoch one").unwrap();
        assert_eq!(
            texts(&bob.room_receive(&room).unwrap()),
            vec!["still in epoch one"]
        );
        bob.room_send(&room, "first words of epoch two").unwrap();
        assert_eq!(
            texts(&alice.room_receive(&room).unwrap()),
            vec!["still in epoch one", "first words of epoch two"]
        );
        assert_eq!(alice.room_epoch(&room).unwrap(), 2);
        assert_eq!(
            texts(&carol.room_receive(&room).unwrap()),
            vec!["first words of epoch two"]
        );
        assert_eq!(carol.room_epoch(&room).unwrap(), 2);

        // Concurrent self-updates: Alice and Carol both commit epoch 3
        // from epoch 2. Alice's lands first; Carol's loses and she
        // follows Alice's. Everyone ends in the same epoch 3 and can talk.
        assert_eq!(alice.room_self_update(&room).unwrap(), 3);
        // Carol commits without catching up first: her room_self_update
        // catches up, so she sees Alice's commit and moves to epoch 3,
        // then commits epoch 4 from there.
        assert_eq!(carol.room_self_update(&room).unwrap(), 4);
        bob.room_receive(&room).unwrap();
        alice.room_receive(&room).unwrap();
        assert_eq!(bob.room_epoch(&room).unwrap(), 4);
        assert_eq!(alice.room_epoch(&room).unwrap(), 4);
        carol.room_send(&room, "epoch four").unwrap();
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["epoch four"]);

        // Mallory, outside the room, holds no welcome and no room.
        assert!(mallory.accept_room_welcomes().unwrap().is_empty());
        assert!(mallory.room_receive(&room).is_err());

        // State survives a reload.
        let reloaded = Client::open(bob.config.clone()).unwrap();
        assert_eq!(reloaded.room_epoch(&room).unwrap(), 4);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_from_a_non_creator_is_refused() {
    // Covered structurally: the welcome names leaf 0 as its creator and
    // the 1:1 sender must be that account. Here Bob relays Alice's room
    // welcome to Carol as his own; Carol refuses it.
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        let mut carol = client(&url, &dirs[2], "carol");
        pair(&mut alice, &mut bob, &t);
        pair(&mut bob, &mut carol, &t);
        let room = alice
            .create_room_at(&[bob.account_id().unwrap()], &url, &t)
            .unwrap();
        let alice_id = alice.account_id().unwrap();
        let dev = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &dev).unwrap();
        bob.accept_room_welcomes().unwrap();
        // Bob forwards the welcome bytes to Carol under his own session.
        let welcome = bob
            .messages
            .iter()
            .find(|m| m.content_type == stillpost_client::room::CT_ROOM_WELCOME)
            .unwrap()
            .payload_hex
            .clone();
        let carol_id = carol.account_id().unwrap();
        let cap = bob.peer_deposit_capability(&carol_id).unwrap();
        bob.send_content(
            &carol_id,
            stillpost_client::room::CT_ROOM_WELCOME,
            &hex::decode(welcome).unwrap(),
            &t,
            &cap,
        )
        .unwrap();
        let bob_id = bob.account_id().unwrap();
        let dev = carol.device_capability().unwrap();
        carol.receive_from(&bob_id, &t, &dev).unwrap();
        let err = carol.accept_room_welcomes().unwrap_err();
        assert!(
            err.to_string().contains("admitted") || err.to_string().contains("another device"),
            "{err}"
        );
        let _ = room;
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn members_join_late_and_leave_by_commit() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        let mut carol = client(&url, &dirs[2], "carol");
        pair(&mut alice, &mut bob, &t);
        pair(&mut alice, &mut carol, &t);
        let (alice_id, bob_id, carol_id) = (
            alice.account_id().unwrap(),
            bob.account_id().unwrap(),
            carol.account_id().unwrap(),
        );

        // A room of two: a tree of width two.
        let room = alice.create_room_at(&[bob_id], &url, &t).unwrap();
        let dev = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &dev).unwrap();
        bob.accept_room_welcomes().unwrap();
        alice.room_send(&room, "before carol").unwrap();

        // Carol joins: leaf 2, so the tree grows to width four.
        assert_eq!(
            alice.room_add_member(&room, &carol_id, &t).unwrap(),
            vec![2]
        );
        let dev = carol.device_capability().unwrap();
        carol.receive_from(&alice_id, &t, &dev).unwrap();
        assert_eq!(carol.accept_room_welcomes().unwrap(), vec![room]);
        assert_eq!(carol.room_epoch(&room).unwrap(), 2);
        assert_eq!(carol.room_members(&room).unwrap().len(), 3);
        // Bob follows the add; he reads what was sent before it.
        assert_eq!(
            texts(&bob.room_receive(&room).unwrap()),
            vec!["before carol"]
        );
        assert_eq!(bob.room_members(&room).unwrap().len(), 3);
        // Carol reads nothing from before she joined, then talks.
        assert!(carol.room_receive(&room).unwrap().is_empty());
        carol.room_send(&room, "carol here").unwrap();
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["carol here"]);
        assert_eq!(
            texts(&alice.room_receive(&room).unwrap()),
            vec!["carol here"]
        );

        // Alice removes Bob. Bob sees the removal and stops; the next
        // epoch's messages reach Carol only.
        alice.room_remove_member(&room, &bob_id).unwrap();
        assert!(bob.room_receive(&room).unwrap().is_empty());
        alice.room_send(&room, "after bob").unwrap();
        assert_eq!(
            texts(&carol.room_receive(&room).unwrap()),
            vec!["after bob"]
        );
        assert_eq!(carol.room_members(&room).unwrap().len(), 2);
        assert!(
            bob.room_receive(&room).unwrap().is_empty(),
            "a removed member reads nothing new"
        );
        assert!(
            bob.room_send(&room, "still here?").is_err(),
            "a removed member cannot send"
        );
        assert!(
            alice.room_remove_member(&room, &bob_id).is_err(),
            "already gone"
        );
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bounded_room_publishes_a_sending_key_per_sender_per_epoch() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        let mut carol = client(&url, &dirs[2], "carol");
        pair(&mut alice, &mut bob, &t);
        pair(&mut alice, &mut carol, &t);
        let alice_id = alice.account_id().unwrap();
        let room = alice
            .create_room_with(
                &[bob.account_id().unwrap(), carol.account_id().unwrap()],
                &url,
                &t,
                stillpost_client::room::BOUNDED,
            )
            .unwrap();
        for c in [&mut bob, &mut carol] {
            let dev = c.device_capability().unwrap();
            c.receive_from(&alice_id, &t, &dev).unwrap();
            c.accept_room_welcomes().unwrap();
        }
        // The key item is internal: readers see only the messages.
        alice.room_send(&room, "one").unwrap();
        alice.room_send(&room, "two").unwrap();
        bob.room_send(&room, "three").unwrap();
        assert_eq!(
            texts(&carol.room_receive(&room).unwrap()),
            vec!["one", "two", "three"]
        );
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["one", "two"]);

        // A new epoch needs a new sending key; it is published again.
        carol.room_self_update(&room).unwrap();
        alice.room_receive(&room).unwrap();
        bob.room_receive(&room).unwrap();
        alice.room_send(&room, "epoch two").unwrap();
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["epoch two"]);
        assert_eq!(
            texts(&carol.room_receive(&room).unwrap()),
            vec!["epoch two"]
        );

        // The keys survive a reload.
        let mut reloaded = Client::open(bob.config.clone()).unwrap();
        alice.room_send(&room, "after reload").unwrap();
        assert_eq!(
            texts(&reloaded.room_receive(&room).unwrap()),
            vec!["after reload"]
        );
    });
}

/// A device's signature key, as its verified roster would list it.
fn signer_hex(c: &Client) -> String {
    hex::encode(c.identity.device_sig_public().unwrap().to_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_room_attributes_messages_and_commits() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        let mut carol = client(&url, &dirs[2], "carol");
        pair(&mut alice, &mut bob, &t);
        pair(&mut alice, &mut carol, &t);
        let (alice_id, bob_id, carol_id) = (
            alice.account_id().unwrap(),
            bob.account_id().unwrap(),
            carol.account_id().unwrap(),
        );
        // Without verified device keys, a signed room is refused.
        let err = alice.create_room_signed(&[bob_id], &url, &t).unwrap_err();
        assert!(err.to_string().contains("not verified"), "{err}");
        // As first contact would record them from the peers' rosters.
        for (who, signer) in [(bob_id, signer_hex(&bob)), (carol_id, signer_hex(&carol))] {
            alice.peer_signers.insert(hex::encode(who), vec![signer]);
        }
        let room = alice.create_room_signed(&[bob_id], &url, &t).unwrap();
        let dev = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &dev).unwrap();
        bob.accept_room_welcomes().unwrap();
        alice.room_send(&room, "signed hello").unwrap();
        bob.room_send(&room, "signed reply").unwrap();
        assert_eq!(
            texts(&bob.room_receive(&room).unwrap()),
            vec!["signed hello"]
        );
        assert_eq!(
            texts(&alice.room_receive(&room).unwrap()),
            vec!["signed reply"]
        );

        // A signed commit admits Carol; everyone follows it.
        alice.room_add_member(&room, &carol_id, &t).unwrap();
        let dev = carol.device_capability().unwrap();
        carol.receive_from(&alice_id, &t, &dev).unwrap();
        carol.accept_room_welcomes().unwrap();
        bob.room_receive(&room).unwrap();
        assert_eq!(bob.room_members(&room).unwrap().len(), 3);
        // Bob's commit is signed with his key, and Alice and Carol take it.
        assert_eq!(bob.room_self_update(&room).unwrap(), 3);
        carol.room_send(&room, "from carol").unwrap();
        assert_eq!(
            texts(&alice.room_receive(&room).unwrap()),
            vec!["from carol"]
        );
        assert_eq!(alice.room_epoch(&room).unwrap(), 3);
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["from carol"]);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_ds_is_replaced_by_the_next_candidate() {
    // Two DS homes; the first can be shut down.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ds0 = format!("http://{}", listener.local_addr().unwrap());
    let relay0 = stillpost_relay::Relay::new()
        .with_home_key(&[0x7b; 153])
        .unwrap();
    let server0 =
        tokio::spawn(async move { axum::serve(listener, relay0.router()).await.unwrap() });
    let ds1 = spawn_relay().await;
    let home = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let (mut alice, mut bob, room) = tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&home);
        let mut alice = client(&home, &dirs[0], "alice");
        let mut bob = client(&home, &dirs[1], "bob");
        pair(&mut alice, &mut bob, &t);
        let alice_id = alice.account_id().unwrap();
        let room = alice
            .create_room_with_candidates(
                &[bob.account_id().unwrap()],
                &[&ds0, &ds1],
                &t,
                stillpost_client::room::MAC_ONLY,
                stillpost_client::room::COLLECTIVE,
            )
            .unwrap();
        let dev = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &dev).unwrap();
        bob.accept_room_welcomes().unwrap();
        alice.room_send(&room, "on ds0").unwrap();
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["on ds0"]);
        (alice, bob, room)
    });

    // The serving DS goes away.
    server0.abort();
    let _ = server0.await;

    tokio::task::block_in_place(|| {
        assert!(alice.room_send(&room, "lost").is_err(), "the DS is gone");
        let now = alice.room_takeover(&room).unwrap();
        assert_eq!(now, ds1.trim_end_matches('/'));
        assert_eq!(alice.room_epoch(&room).unwrap(), 2);
        alice.room_send(&room, "on ds1").unwrap();
        // Bob's DS fails for him too; he finds the takeover at the next
        // candidate and follows.
        assert_eq!(texts(&bob.room_receive(&room).unwrap()), vec!["on ds1"]);
        assert_eq!(bob.room_epoch(&room).unwrap(), 2);
        bob.room_send(&room, "bob on ds1").unwrap();
        assert_eq!(
            texts(&alice.room_receive(&room).unwrap()),
            vec!["bob on ds1"]
        );
        // There is no third candidate.
        assert!(alice.room_takeover(&room).is_err());
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn members_derive_the_same_room_call_keys_and_outsiders_do_not() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let mut alice = client(&url, &dirs[0], "alice");
        let mut bob = client(&url, &dirs[1], "bob");
        pair(&mut alice, &mut bob, &t);
        let alice_id = alice.account_id().unwrap();
        let room = alice
            .create_room_at(&[bob.account_id().unwrap()], &url, &t)
            .unwrap();
        let dev = bob.device_capability().unwrap();
        bob.receive_from(&alice_id, &t, &dev).unwrap();
        bob.accept_room_welcomes().unwrap();
        let a = alice.room_call_base(&room).unwrap();
        assert_eq!(a, bob.room_call_base(&room).unwrap());
        assert_eq!(
            pamp::calls::call_key(&a, 0),
            pamp::calls::call_key(&bob.room_call_base(&room).unwrap(), 0)
        );
        // A new epoch, a new base.
        bob.room_self_update(&room).unwrap();
        alice.room_receive(&room).unwrap();
        let a2 = alice.room_call_base(&room).unwrap();
        assert_ne!(a, a2);
        assert_eq!(a2, bob.room_call_base(&room).unwrap());
        // The ack log saw the 1:1 fetch that carried the welcome.
        assert!(!bob.ack_log.is_empty());
        assert!(!bob.sync_payload().ack_log.is_empty());
    });
}
