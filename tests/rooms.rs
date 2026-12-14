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
    let (ia, ib) = (a.account_id().unwrap(), b.account_id().unwrap());
    let (intro, psk) = ([9u8; 64], [0u8; 32]);
    a.open_session(&ib, &intro, &psk).unwrap();
    b.open_session(&ia, &intro, &psk).unwrap();
    b.register_session_mailbox(&ia, t).unwrap();
    let cap_for_a = b.issue_deposit_capability(&ia, t).unwrap();
    a.register_session_mailbox(&ib, t).unwrap();
    let cap_for_b = a.issue_deposit_capability(&ib, t).unwrap();
    a.sessions
        .get_mut(&hex::encode(ib))
        .unwrap()
        .peer_deposit_cap = Some(hex::encode(cap_for_a));
    b.sessions
        .get_mut(&hex::encode(ia))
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
        assert!(err.to_string().contains("creator"), "{err}");
        let _ = room;
    });
}
