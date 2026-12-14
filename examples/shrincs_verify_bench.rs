//! Times SHRINCS verification on this machine: the number a phone wallet has to
//! live with. Stateful signatures are 548-660 bytes, stateless ones 5 777, so
//! both matter. `cargo run --release --example shrincs_verify_bench`
//!
//! Médiane et percentiles sur 200 échantillons, la méthodologie de shrincs-native
//! (`tests/bench_verify.c`) : une moyenne sur peu d'itérations ne veut rien dire,
//! et deux implémentations ne se comparent que sur la même machine, au même instant.
//! Épingler le processus : `taskset -c 2 ./target/release/examples/shrincs_verify_bench`.

use std::time::Instant;

fn hexd(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let raw = std::fs::read_to_string("tests/data/shrincsnet/shrincs_vectors.json").unwrap();
    let cases: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let cases = cases.as_array().unwrap();

    // Le plus petit lot = signatures à état, le plus gros = sans état.
    let mut stateful: Option<&serde_json::Value> = None;
    let mut stateless: Option<&serde_json::Value> = None;
    for c in cases {
        let n = c["sig"].as_str().unwrap().len() / 2;
        if n < 700 && stateful.is_none_or(|s| n < s["sig"].as_str().unwrap().len() / 2) {
            stateful = Some(c);
        }
        if n > 5_000 && stateless.is_none_or(|s| n > s["sig"].as_str().unwrap().len() / 2) {
            stateless = Some(c);
        }
    }

    const ECHANTILLONS: usize = 200;

    for (label, case) in [
        ("à état (548-660 o)", stateful),
        ("sans état (5 777 o)", stateless),
    ] {
        let Some(c) = case else {
            println!("{label}: aucun vecteur trouvé");
            continue;
        };
        let sig = hexd(c["sig"].as_str().unwrap());
        let pk = hexd(c["pubkey"].as_str().unwrap());
        let msg = hexd(c["msg"].as_str().unwrap());
        let ctx = hexd(c["ctx"].as_str().unwrap());
        assert!(
            shorproof::shrincs::verify(&msg, &sig, &ctx, &pk),
            "{label}: le vecteur ne vérifie pas"
        );

        // Un tour à blanc pour ne pas mesurer le premier accès.
        assert!(shorproof::shrincs::verify(&msg, &sig, &ctx, &pk));

        let mut durees: Vec<f64> = Vec::with_capacity(ECHANTILLONS);
        for _ in 0..ECHANTILLONS {
            let t = Instant::now();
            let ok = shorproof::shrincs::verify(&msg, &sig, &ctx, &pk);
            let ecoule = t.elapsed().as_secs_f64() * 1e9; // nanosecondes
            assert!(ok);
            durees.push(ecoule);
        }
        durees.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = durees[ECHANTILLONS / 2];
        let p10 = durees[ECHANTILLONS / 10];
        let p90 = durees[(ECHANTILLONS * 9) / 10];
        println!(
            "{label}: {} o de signature | med {med:.0} ns | p10 {p10:.0} | p90 {p90:.0} | {:.0} verif/s",
            sig.len(),
            1e9 / med
        );
    }
}
