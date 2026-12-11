//! Two legs on one machine: offer, answer, connect, keys, and audio
//! both ways through opus and SFrame. The whole media path of §16.7,
//! before any native client touches it.

use stillpost_client::call::{CallEngine, CallState};

fn tone(seed: f64, n: usize) -> Vec<i16> {
    (0..n)
        .map(|i| ((seed + i as f64 * 0.05).sin() * 8000.0) as i16)
        .collect()
}

#[test]
fn leg_round_trip() {
    // The dev-dependency graph pulls two rustls providers (the relay test
    // dep adds aws-lc-rs beside ring), so pick one explicitly.
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let a = CallEngine::new("").expect("leg a");
    let b = CallEngine::new("").expect("leg b");

    let offer = a.offer().expect("offer");
    assert!(offer.contains("m=audio"), "audio in the offer");
    assert!(offer.contains("opus"), "opus in the offer");
    assert!(
        offer.contains("a=candidate"),
        "ICE gathered inside the SDP (§16.7)"
    );

    let answer = b.answer(&offer).expect("answer");
    assert!(answer.contains("m=audio"), "audio in the answer");
    a.set_answer(&answer).expect("set answer");

    // The call secret: the offerer generates it and ships it in the
    // offer signal (§16.4); both sides derive their base keys from it.
    let secret = [0x5au8; 32];
    a.set_keys(1, 2, &secret).expect("keys a");
    b.set_keys(2, 1, &secret).expect("keys b");

    // Connect on host candidates.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if a.state() == CallState::Connected && b.state() == CallState::Connected {
            break;
        }
        if a.state() == CallState::Failed || b.state() == CallState::Failed {
            panic!("a leg failed: a={:?} b={:?}", a.state(), b.state());
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never connected: a={:?} b={:?}",
            a.state(),
            b.state()
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // Talk both ways: a 20 ms frame per tick, drained opposite. The
    // audio must arrive decrypted — SFrame ciphertext would fail the
    // opus decode and stay silent.
    let mut b_heard = 0i64;
    let mut a_heard = 0i64;
    for _ in 0..150u32 {
        a.push_mic(&tone(0.0, 960));
        b.push_mic(&tone(1.7, 960));
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut sink = vec![0i16; 4800];
        let got_b = b.pull_speaker(&mut sink);
        b_heard += sink[..got_b]
            .iter()
            .map(|&s| i64::from(s.abs() > 100))
            .sum::<i64>();
        let got_a = a.pull_speaker(&mut sink);
        a_heard += sink[..got_a]
            .iter()
            .map(|&s| i64::from(s.abs() > 100))
            .sum::<i64>();
    }
    assert!(
        b_heard > 500,
        "b heard a: only {b_heard} live samples of ~4800"
    );
    assert!(
        a_heard > 500,
        "a heard b: only {a_heard} live samples of ~4800"
    );

    a.close();
    b.close();
    assert_eq!(a.state(), CallState::Closed);
}
