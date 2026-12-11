//! Verification cost of SHRINCS vs BIP-340 Schnorr, used to calibrate the
//! experimental CHECKSIGMUX sigops cost. `cargo run --release --example shrincs_bench`
use std::time::Instant;

use secp256k1::Keypair;
use shorproof::{interpreter::verify_schnorr, shrincs};

fn time<F: FnMut() -> bool>(n: u32, mut f: F) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        assert!(std::hint::black_box(f()));
    }
    t.elapsed().as_secs_f64() * 1e6 / n as f64
}

fn main() {
    let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
    let xonly = kp.x_only_public_key().0.to_byte_array();
    let msg = [0x42u8; 32];
    let sig = kp.sign_schnorr_no_aux_rand(&msg).to_byte_array();
    let schnorr = time(20_000, || verify_schnorr(&sig, &xonly, &msg));
    println!("schnorr verify            {schnorr:8.1} us  (= 50 units)");
    let mut psk = [0u8; 66];
    psk[65] = 3;
    let ppk = shorproof::p521::pubkey(&psk).unwrap();
    let psig = shorproof::p521::sign(&psk, &msg).unwrap();
    let p521 = time(300, || shorproof::p521::verify(&psig, &ppk, &msg));
    println!(
        "p-521 schnorr verify      {p521:8.1} us  = {:6.1} secp256k1 schnorr",
        p521 / schnorr
    );

    for (shape, depth, ctrs) in [
        (shrincs::FXMSS_SHAPE_UNBALANCED, 8u8, vec![0u64, 7]),
        (shrincs::FXMSS_SHAPE_UNBALANCED, 64, vec![63]),
        (shrincs::FXMSS_SHAPE_BALANCED, 10, vec![0]),
    ] {
        let (sk, pk) = shrincs::keygen(&[9u8; 48], [shape, depth]).unwrap();
        for ctr in ctrs.into_iter().map(Some).chain([None]) {
            let s = shrincs::sign(&msg, b"", &sk, ctr, None).unwrap();
            let n = if ctr.is_some() { 2_000 } else { 300 };
            let t = time(n, || shrincs::verify(&msg, &s, b"", &pk));
            println!(
                "shrincs shape {shape} depth {depth:3} ctr {:>5}: {:5} bytes {t:8.1} us = {:6.1} schnorr",
                ctr.map(|c| c.to_string()).unwrap_or("none".into()),
                s.len(),
                t / schnorr
            );
        }
    }
}
