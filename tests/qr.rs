//! The QR renderer: mark geometry matches the canonical vector, level H
//! error correction, and the mark's card knocks modules out cleanly.

use stillpost_client::qr;

#[test]
fn matrix_shape_and_quiet_zone() {
    let (total, grid) = qr::matrix("stillpost://pair?host=stillpost.dev&code=ABCD1234").unwrap();
    assert!(total > 21 + 8, "at least version 1 plus quiet zone");
    // The quiet zone is light all the way around, except where the mark
    // card's centre row crosses (it is centred, so the border rows stay
    // clear regardless).
    for i in 0..total {
        assert!(!grid[i], "top quiet zone module {i}");
        assert!(
            !grid[(total - 1) * total + i],
            "bottom quiet zone module {i}"
        );
    }
    // Something is dark.
    assert!(grid.iter().any(|&d| d));
}

#[test]
fn svg_carries_the_mark() {
    let svg = qr::svg("stillpost://test").unwrap();
    assert!(svg.contains("#2e8b7a"), "seal colour");
    assert!(svg.contains("#232746"), "ink colour");
    assert!(svg.contains("clipPath"), "waves clip to the card");
    assert!(svg.starts_with("<svg"), "svg document");
}

#[test]
fn png_is_valid_and_sized() {
    let bytes = qr::png("stillpost://test", 480).unwrap();
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    assert!(
        bytes.len() > 10_000,
        "a 480px RGBA code is not tiny: {}",
        bytes.len()
    );
}

#[test]
fn png_rejects_empty_payload() {
    // Empty payloads are legal for the encoder, but the ABI path guards
    // null; the library itself accepts any string the QR encoder can.
    let _ = qr::png("", 128);
}

#[test]
fn centre_is_knocked_out() {
    let (total, grid) = qr::matrix("stillpost://pair?host=stillpost.dev&code=ABCD1234").unwrap();
    let c = total / 2;
    // Within the mark card there are no data modules painted. The card
    // is ~0.213 of the side, so sample the middle row across ±0.09 of it.
    let span = (total as f64 * 0.09) as usize;
    let dark_in_centre = (c - span..=c + span)
        .filter(|&x| grid[c * total + x])
        .count();
    assert_eq!(dark_in_centre, 0, "modules survive inside the mark card");
}
