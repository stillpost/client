//! RFC 9605 Appendix C vectors for suite 0x0005 (the web's sframe.test.ts),
//! plus header forms and fail-closed checks.

use stillpost_client::sframe::*;

fn h(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rfc_9605_appendix_c() {
    let kid = 0x123u64;
    let ctr = 0x4567u64;
    let k = derive_key(kid, &h("000102030405060708090a0b0c0d0e0f"));
    assert_eq!(
        hex(&k.raw_key),
        "d3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633",
        "sframe_key"
    );
    assert_eq!(hex(&k.salt), "84991c167b8cd23c93708ec7", "sframe_salt");
    let metadata = h("4945544620534672616d65205747");
    let pt = h("64726166742d696574662d736672616d652d656e63");
    let ct = encrypt(&k, ctr, &pt, &metadata).unwrap();
    assert_eq!(
        hex(&ct),
        "990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279",
        "ciphertext"
    );
    let keys = vec![(kid, k.clone())];
    assert_eq!(decrypt(&keys, &ct, &metadata).unwrap().2, pt);
}

#[test]
fn header_forms() {
    for (kd, c, want) in [
        (0u64, 0u64, "00"),
        (7, 7, "77"),
        (0, 8, "0808"),
        (8, 0, "8008"),
        (0x123, 0x4567, "9901234567"),
        (0xffffffffffffffff, 0, "f0ffffffffffffffff"),
    ] {
        let enc = encode_header(kd, c);
        assert_eq!(hex(&enc), want, "header kid={kd} ctr={c}");
        let (dkid, dctr, len) = decode_header(&enc).unwrap();
        assert_eq!((dkid, dctr, len), (kd, c, enc.len()));
    }
}

#[test]
fn fail_closed() {
    let k = derive_key(0x123, &h("000102030405060708090a0b0c0d0e0f"));
    let metadata = h("4945544620534672616d65205747");
    let pt = h("64726166742d696574662d736672616d652d656e63");
    let ct = encrypt(&k, 0x4567, &pt, &metadata).unwrap();
    let keys = vec![(0x123, k)];
    let flip = |b: &[u8], i: usize| {
        let mut c = b.to_vec();
        c[i] ^= 1;
        c
    };
    assert!(decrypt(&keys, &flip(&ct, ct.len() - 1), &metadata).is_err());
    assert!(decrypt(&keys, &flip(&ct, 4), &metadata).is_err());
    assert!(decrypt(&keys, &ct, &[]).is_err());
    assert!(decrypt(&[], &ct, &metadata).is_err());
}

#[test]
fn media_base_key_shape() {
    let k = media_base_key(&[0u8; 32], 1);
    assert_eq!(k.len(), 32);
    assert_ne!(k, media_base_key(&[0u8; 32], 2));
}
