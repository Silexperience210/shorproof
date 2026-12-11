//! Writes seed inputs for `fuzz/` (valid SHRINCS signatures in the
//! `shrincs_verify` layout). `cargo run --release --example fuzz_seeds`
use shorproof::shrincs;

fn main() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/shrincs_verify");
    std::fs::create_dir_all(dir).unwrap();
    let msg = [0x5c; 32];
    for (i, (shape, depth, ctr)) in [
        (0u8, 6u8, Some(0u64)),
        (0, 6, Some(6)),
        (1, 3, Some(5)),
        (0, 6, None),
    ]
    .into_iter()
    .enumerate()
    {
        let (sk, pk) = shrincs::keygen(&[0x42; 48], [shape, depth]).unwrap();
        let sig = shrincs::sign(&msg, b"", &sk, ctr, None).unwrap();
        assert!(shrincs::verify(&msg, &sig, b"", &pk));
        let input = [&[0u8, 32][..], &msg, &pk, &sig].concat();
        std::fs::write(format!("{dir}/valid-{i}"), input).unwrap();
    }
}
