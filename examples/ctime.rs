//! Constant-time check of the signers, under valgrind (the method of
//! libsecp256k1's `ctime_tests`): the secret keys are marked as undefined
//! memory, so memcheck reports any branch or memory access that depends on
//! them. Only values that signing publishes on purpose are declassified
//! (see `shorproof::ct`).
//!
//! ```sh
//! RUSTFLAGS="--cfg shorproof_ctime" cargo build --release --example ctime --target-dir target/ctime
//! valgrind --error-exitcode=42 target/ctime/release/examples/ctime
//! ```
//!
//! Without `--cfg shorproof_ctime` (or without valgrind) it only signs.
use shorproof::ct::{classify, declassify};
use shorproof::{p521, shrincs};

fn main() {
    let msg = b"shorproof constant-time check";

    // P-521 Schnorr.
    let mut sk = [0u8; 66];
    for (i, b) in sk.iter_mut().enumerate().skip(2) {
        *b = (i * 7 + 3) as u8;
    }
    let pk = p521::pubkey(&sk).unwrap();
    for round in 0..3u8 {
        sk[65] ^= round;
        let pk = p521::pubkey(&sk).unwrap();
        classify(&sk);
        let sig = p521::sign(&sk, msg).unwrap();
        declassify(&sig);
        declassify(&sk);
        assert!(p521::verify(&sig, &pk, msg));
    }
    let _ = pk;

    // SHRINCS: key generation, stateful signatures, then stateless.
    let mut seed = [0u8; 48];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i * 13 + 1) as u8;
    }
    classify(&seed[..32]);
    let (sk, pk) = shrincs::keygen(&seed, [shrincs::FXMSS_SHAPE_UNBALANCED, 3]).unwrap();
    declassify(&pk);
    declassify(&sk[32..]);
    for ctr in [Some(0), Some(1), Some(3), None] {
        let sig = shrincs::sign(msg, b"", &sk, ctr, None).unwrap();
        declassify(&sig);
        assert!(shrincs::verify(msg, &sig, b"", &pk));
    }
    println!("signed and verified: P-521 x3, SHRINCS keygen + 4 signatures");
}
