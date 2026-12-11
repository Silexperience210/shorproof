//! The stateful SHRINCS signer never reuses a leaf, persists before it
//! returns, refuses resets and concurrent use, and falls back to stateless
//! signing whenever its state cannot be trusted.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use shorproof::shrincs::{self, FXMSS_SHAPE_BALANCED, FXMSS_SHAPE_UNBALANCED};
use shorproof::shrincs_signer::{Signer, SignerError, State, last_counter};

fn tmp_state() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "shorproof-signer-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("key.state")
}

fn key(depth: u8) -> [u8; shrincs::SECKEY_SIZE] {
    shrincs::keygen(&[depth; 48], [FXMSS_SHAPE_UNBALANCED, depth])
        .unwrap()
        .0
}

/// (leaf height, leaf index) of a stateful signature, `None` if stateless.
fn leaf_of(sig: &[u8]) -> Option<(u8, Vec<u8>)> {
    (sig[0] != shrincs::FXMSS_HEIGHT).then(|| {
        let depth = 255 - sig[0] as usize;
        let idx = depth.min(64).div_ceil(8);
        (sig[0], sig[17..17 + idx].to_vec())
    })
}

#[test]
fn counts_up_then_exhausts_then_goes_stateless() {
    let sk = key(3);
    let pk = shrincs::pubkey_from_seckey(&sk);
    let path = tmp_state();
    let mut s = Signer::create(sk, &path).unwrap();
    let mut used = HashSet::new();
    for i in 0..6u8 {
        let before = s.state();
        let msg = [i; 32];
        let sig = s.sign(&msg, b"").unwrap();
        assert!(shrincs::verify(&msg, &sig, b"", &pk));
        match before {
            State::Next(n) => {
                assert_eq!(n, i as u64);
                assert!(used.insert(leaf_of(&sig).expect("stateful")), "leaf reused");
                // Persisted before the signature was returned.
                let on_disk = std::fs::read_to_string(&path).unwrap();
                assert!(
                    on_disk.ends_with(
                        if n < 3 {
                            format!("next {}\n", n + 1)
                        } else {
                            "exhausted\n".into()
                        }
                        .as_str()
                    )
                );
            }
            _ => {
                assert_eq!(sig.len(), shrincs::SHRINCS_SL_SIGNATURE_SIZE);
                assert_eq!(before, State::Exhausted);
            }
        }
    }
    assert_eq!(used.len(), 4); // counters 0..=3
}

#[test]
fn state_survives_restart_and_cannot_be_reset() {
    let sk = key(4);
    let path = tmp_state();
    let mut used = HashSet::new();
    {
        let mut s = Signer::create(sk, &path).unwrap();
        used.insert(leaf_of(&s.sign(b"a", b"").unwrap()).unwrap());
        used.insert(leaf_of(&s.sign(b"b", b"").unwrap()).unwrap());
    }
    // "Crash" + restart: the counter continues.
    let mut s = Signer::open(sk, &path).unwrap();
    assert_eq!(s.state(), State::Next(2));
    assert!(used.insert(leaf_of(&s.sign(b"c", b"").unwrap()).unwrap()));
    drop(s);
    // No reset through create().
    assert!(matches!(
        Signer::create(sk, &path),
        Err(SignerError::StateExists(_))
    ));
    assert_eq!(Signer::open(sk, &path).unwrap().state(), State::Next(3));
}

#[test]
fn untrusted_state_means_stateless_only() {
    let sk = key(4);
    let pk = shrincs::pubkey_from_seckey(&sk);
    let pk_hex = hex::encode(pk);

    // Missing state file (e.g. key restored from a backup).
    let path = tmp_state();
    let mut s = Signer::open(sk, &path).unwrap();
    assert_eq!(s.state(), State::Unavailable);
    let sig = s.sign(b"m", b"").unwrap();
    assert_eq!(sig.len(), shrincs::SHRINCS_SL_SIGNATURE_SIZE);
    assert!(shrincs::verify(b"m", &sig, b"", &pk));
    drop(s);
    assert!(!path.exists(), "an unavailable state is never written");

    // Corrupted, out of range, or with trailing junk.
    for body in [
        "garbage".to_string(),
        format!("shorproof-shrincs-state v1\npubkey {pk_hex}\nnext 5\n"),
        format!("shorproof-shrincs-state v1\npubkey {pk_hex}\nnext -1\n"),
        format!("shorproof-shrincs-state v1\npubkey {pk_hex}\nnext 1\nnext 0\n"),
        format!("shorproof-shrincs-state v1\npubkey {pk_hex}\n"),
    ] {
        std::fs::write(&path, &body).unwrap();
        let mut s = Signer::open(sk, &path).unwrap();
        assert_eq!(s.state(), State::Unavailable, "{body:?}");
        assert_eq!(s.sign(b"m", b"").unwrap()[0], shrincs::FXMSS_HEIGHT);
        drop(s);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            body,
            "left untouched"
        );
    }

    // A state file for another key is an error, not a fallback.
    let other = key(5);
    let path2 = tmp_state();
    drop(Signer::create(other, &path2).unwrap());
    assert!(matches!(
        Signer::open(sk, &path2),
        Err(SignerError::WrongKey)
    ));
}

#[test]
fn no_concurrent_signers() {
    let sk = key(2);
    let path = tmp_state();
    let s = Signer::create(sk, &path).unwrap();
    assert!(matches!(
        Signer::open(sk, &path),
        Err(SignerError::Locked(_))
    ));
    drop(s);
    let _again = Signer::open(sk, &path).unwrap();
}

#[test]
fn failed_persist_signs_nothing() {
    let sk = key(2);
    let path = tmp_state();
    let mut s = Signer::create(sk, &path).unwrap();
    // Block the temp file path with a directory so the write fails.
    std::fs::create_dir(path.with_extension("state.tmp")).unwrap();
    assert!(matches!(s.sign(b"x", b""), Err(SignerError::Io(_))));
    assert_eq!(s.state(), State::Next(0));
    std::fs::remove_dir(path.with_extension("state.tmp")).unwrap();
    assert_eq!(leaf_of(&s.sign(b"x", b"").unwrap()).unwrap().0, 254);
}

#[test]
fn counter_ranges() {
    assert_eq!(last_counter([FXMSS_SHAPE_UNBALANCED, 8]), Some(8));
    assert_eq!(last_counter([FXMSS_SHAPE_BALANCED, 10]), Some(1023));
    assert_eq!(last_counter([FXMSS_SHAPE_BALANCED, 64]), Some(u64::MAX));
    assert_eq!(last_counter([FXMSS_SHAPE_BALANCED, 65]), None);
    assert_eq!(last_counter([FXMSS_SHAPE_UNBALANCED, 0]), None);
    assert_eq!(last_counter([2, 4]), None);
}

#[test]
fn restored_state_file_is_refused_and_signs_statelessly() {
    let dir =
        std::env::temp_dir().join(format!("shorproof-signer-rollback-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("k.state");
    let sk = key(2);
    {
        let mut s = Signer::create(sk, &path).unwrap();
        assert_eq!(s.state(), State::Next(0));
        s.sign(&[1u8; 32], b"").unwrap(); // counter 0 -> state Next(1)
    }
    let saved = std::fs::read_to_string(&path).unwrap();
    {
        let mut s = Signer::open(sk, &path).unwrap();
        assert_eq!(s.state(), State::Next(1));
        s.sign(&[2u8; 32], b"").unwrap(); // counter 1 -> state Next(2)
    }
    // Put the old state file back, as a restored backup would.
    std::fs::write(&path, &saved).unwrap();
    let mut s = Signer::open(sk, &path).unwrap();
    assert_eq!(
        s.state(),
        State::Unavailable,
        "a state file behind its log must not sign statefully again"
    );
    // Drop it before reopening: the lock is per signer.

    // It still signs, statelessly, and the signature verifies.
    let sig = s.sign(&[3u8; 32], b"").unwrap();
    assert!(
        sig.len() > 5_000,
        "expected the stateless size, got {}",
        sig.len()
    );
    assert!(shrincs::verify(
        &[3u8; 32],
        &sig,
        b"",
        &shrincs::pubkey_from_seckey(&sk)
    ));
    drop(s);

    // A state whose log says "exhausted" is a rollback too.
    let log = dir.join("k.state.log");
    let mut l = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    use std::io::Write;
    l.write_all(b"exhausted\n").unwrap();
    std::fs::write(&path, &saved).unwrap();
    assert_eq!(Signer::open(sk, &path).unwrap().state(), State::Unavailable);

    let _ = std::fs::remove_dir_all(&dir);
}
