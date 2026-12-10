use stillpost_client::attachment;

#[test]
fn seal_and_open_roundtrip() {
    let data = vec![0xAB; 2 * attachment::CHUNK_SIZE + 123];
    let sealed = attachment::seal(&data, "application/octet-stream", [9u8; 32]).unwrap();
    assert_eq!(sealed.attachment.chunks.len(), 3);
    let opened = attachment::open(&sealed.attachment, &sealed.chunks).unwrap();
    assert_eq!(opened, data);
}

#[test]
fn tampered_chunk_fails() {
    let data = vec![0xCD; 1000];
    let sealed = attachment::seal(&data, "text/plain", [3u8; 32]).unwrap();
    let mut chunks = sealed.chunks.clone();
    chunks[0][0] ^= 1;
    assert!(attachment::open(&sealed.attachment, &chunks).is_err());
}
