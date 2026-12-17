//! Attachments end to end: the manifest over a session, the sealed
//! chunks through an envelope file, and the file saved back whole
//! (optionally gzip-compressed), all against the reference relay.

use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport, RootAuthority};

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

#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_travels_as_a_manifest_and_a_chunk_file() {
    let url = spawn_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    tokio::task::block_in_place(|| {
        let t = HttpTransport::new(&url);
        let (mut alice, _) = account(&url, &dirs[0], "alice", 0x91);
        let (mut bob, _) = account(&url, &dirs[1], "bob", 0x92);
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
        let cap = alice.peer_deposit_capability(&b_id).unwrap();
        let data: Vec<u8> = b"the same bytes, all the way there\n".repeat(200);

        // Compressed: gzip before sealing, mime application/gzip.
        let hashes = alice
            .send_attachment(&b_id, &data, "text/plain", true, &t, &cap)
            .unwrap();
        assert!(!hashes.is_empty());
        let chunk_file = dirs[0].path().join("chunks.pamp");
        assert_eq!(
            alice.write_chunk_file(&hashes, &chunk_file).unwrap(),
            hashes.len()
        );
        // Bob has the manifest, and no chunk yet: saving names what is
        // missing.
        let got = bob.receive_from(&a_id, &t, &bd).unwrap();
        assert!(got.is_empty(), "an attachment is not a text");
        assert_eq!(bob.attachments(&a_id).len(), 1);
        assert_eq!(bob.wanted_chunks().len(), hashes.len());
        let dest = dirs[1].path().join("saved.txt");
        let err = bob.save_attachment(&a_id, 1, &dest).unwrap_err();
        assert!(err.to_string().contains("missing"), "{err}");
        // The chunk file supplies them; a second read takes nothing.
        bob.read_message_file(&chunk_file).unwrap();
        assert!(bob.wanted_chunks().is_empty());
        assert_eq!(bob.read_message_file(&chunk_file).unwrap(), Vec::new());
        // The saved file is the original, decompressed.
        assert_eq!(
            bob.save_attachment(&a_id, 1, &dest).unwrap(),
            data.len() as u64
        );
        assert_eq!(std::fs::read(&dest).unwrap(), data);

        // Uncompressed: a real image, its mime as given, and metadata
        // stripped (a minimal PNG has none, so the bytes come back whole).
        let mut png = Vec::new();
        image::RgbImage::from_pixel(2, 2, image::Rgb([0, 128, 255]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let hashes = alice
            .send_attachment(&b_id, &png, "image/png", false, &t, &cap)
            .unwrap();
        alice.write_chunk_file(&hashes, &chunk_file).unwrap();
        bob.receive_from(&a_id, &t, &bd).unwrap();
        bob.read_message_file(&chunk_file).unwrap();
        let dest2 = dirs[1].path().join("saved.png");
        bob.save_attachment(&a_id, 2, &dest2).unwrap();
        assert_eq!(std::fs::read(&dest2).unwrap(), png);
        let manifest = pamp::Attachment::from_value(
            &pamp::cbor::decode(&bob.attachments(&a_id)[1].payload()).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.mime, "image/png");
    });
}
