//! SHRINCS conformance: rebuild the specification's official vector files
//! (`vectors/keygen.csv` and `vectors/signatures_valid.csv`, produced upstream
//! by `tools/gen_test_vectors.py`) byte for byte, then compare their SHA-256
//! with the fingerprints committed in the SHRINCS repository (rev 4a01ad5).
//!
//! A match proves keygen, both signing paths and the serialization are
//! identical to the reference implementation, without running it.

use bitcoin::hashes::{Hash, sha256};
use shorproof::shrincs::{self, FXMSS_SHAPE_BALANCED, FXMSS_SHAPE_UNBALANCED};

fn fingerprint(name: &str) -> String {
    let p = format!(
        "{}/tests/data/shrincs/{name}.fp",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(p).unwrap().trim().to_string()
}

/// Python's `csv.writer` with default dialect: comma separated, CRLF line ends.
/// Hex and integers never need quoting.
fn csv(rows: &[Vec<String>]) -> Vec<u8> {
    rows.iter()
        .map(|r| r.join(",") + "\r\n")
        .collect::<String>()
        .into_bytes()
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(sha256::Hash::hash(b).to_byte_array())
}

const KEYGEN_INPUTS: [(&str, bool, u8); 6] = [
    ("bxmss-5", true, 5),
    ("bxmss-8", true, 8),
    ("uxmss-5", false, 5),
    ("uxmss-6", false, 6),
    ("uxmss-8", false, 8),
    ("uxmss-255", false, 255),
];

fn derived_seed(label: &str) -> [u8; 48] {
    let a = sha256::Hash::hash(format!("{label}1").as_bytes()).to_byte_array();
    let b = sha256::Hash::hash(format!("{label}2").as_bytes()).to_byte_array();
    let mut s = [0u8; 48];
    s[..32].copy_from_slice(&a);
    s[32..].copy_from_slice(&b[..16]);
    s
}

fn keygen_for(label: &str) -> [u8; shrincs::SECKEY_SIZE] {
    let (_, balanced, depth) = *KEYGEN_INPUTS.iter().find(|i| i.0 == label).unwrap();
    let shape = if balanced {
        FXMSS_SHAPE_BALANCED
    } else {
        FXMSS_SHAPE_UNBALANCED
    };
    shrincs::keygen(&derived_seed(label), [shape, depth])
        .unwrap()
        .0
}

#[test]
fn keygen_csv_matches_official_fingerprint() {
    let mut rows = vec![
        ["seed", "structure", "seckey", "pubkey"]
            .map(String::from)
            .to_vec(),
    ];
    for (label, balanced, depth) in KEYGEN_INPUTS {
        let shape = if balanced {
            FXMSS_SHAPE_BALANCED
        } else {
            FXMSS_SHAPE_UNBALANCED
        };
        let seed = derived_seed(label);
        let (sk, pk) = shrincs::keygen(&seed, [shape, depth]).unwrap();
        assert_eq!(shrincs::pubkey_from_seckey(&sk), pk);
        rows.push(vec![
            hex::encode(seed),
            hex::encode([shape, depth]),
            hex::encode(sk),
            hex::encode(pk),
        ]);
    }
    assert_eq!(sha_hex(&csv(&rows)), fingerprint("keygen.csv"));
}

#[test]
fn signatures_csv_matches_official_fingerprint() {
    // Secret keys and counters exactly as listed in gen_test_vectors.py.
    const UX6: &str = "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061\
                       759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96\
                       000608aaad9493ab2c607c3c3addfa746b6b";
    const BX5: &str = "659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8\
                       fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad\
                       0105d5dab9e1d2e67006791e40f0a8e5f1a9";
    const UX255: &str = "da5224d25101b32ec768fe5d206ec439c1fd6eedad5b4f07ead77a8a36b1158b\
                         18c9d2e2458f0582e6c6b00c8730d32e4f1e1570c8dba6513f40863fb1182bd0\
                         00ff3f9abe47a311611b9c19528571e21f23";
    let inputs: [(&str, Option<u64>); 6] = [
        (UX6, Some(0)),
        (UX6, Some(2)),
        (BX5, Some(22)),
        (UX6, None),
        (UX255, Some(64)),
        (UX255, Some(254)),
    ];
    let mut rows = vec![
        [
            "seckey",
            "pubkey",
            "message",
            "ctx",
            "opt_rand",
            "state_ctr",
            "signature",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let msg = b"hello";
    for (sk_hex, ctr) in inputs {
        let sk: [u8; shrincs::SECKEY_SIZE] = hex::decode(sk_hex.replace(' ', ""))
            .unwrap()
            .try_into()
            .unwrap();
        let label = &sk_hex[..8];
        let pk = shrincs::pubkey_from_seckey(&sk);
        let sig = shrincs::sign(msg, b"", &sk, ctr, None).unwrap();
        assert!(shrincs::verify(msg, &sig, b"", &pk), "{label} ctr {ctr:?}");
        rows.push(vec![
            hex::encode(sk),
            hex::encode(pk),
            hex::encode(msg),
            String::new(),
            String::new(),
            ctr.map(|c| c.to_string()).unwrap_or_default(),
            hex::encode(&sig),
        ]);
    }
    assert_eq!(sha_hex(&csv(&rows)), fingerprint("signatures_valid.csv"));
}

#[test]
fn signature_sizes_and_rejections() {
    let sk = keygen_for("uxmss-6");
    let pk = shrincs::pubkey_from_seckey(&sk);
    let msg = b"shorproof";

    // Stateful: first leaf sits at depth 1 → smallest signature (548 bytes).
    let sf = shrincs::sign(msg, b"", &sk, Some(0), None).unwrap();
    assert_eq!(sf.len(), shrincs::SHRINCS_SF_SIGNATURE_SIZE_MIN);
    // Stateless fallback once the counter runs past the tree (7 leaves).
    let sl = shrincs::sign(msg, b"", &sk, Some(7), None).unwrap();
    assert_eq!(sl.len(), shrincs::SHRINCS_SL_SIGNATURE_SIZE);

    for sig in [&sf, &sl] {
        assert!(shrincs::verify(msg, sig, b"", &pk));
        // Wrong message, wrong context, wrong key.
        assert!(!shrincs::verify(b"shorproof!", sig, b"", &pk));
        assert!(!shrincs::verify(msg, sig, b"ctx", &pk));
        let mut other = pk;
        other[40] ^= 1;
        assert!(!shrincs::verify(msg, sig, b"", &other));
        // Any single flipped byte breaks the signature.
        for pos in [0, 1, 17, sig.len() / 2, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x40;
            assert!(!shrincs::verify(msg, &bad, b"", &pk), "flip at {pos}");
        }
        // Truncated or extended.
        assert!(!shrincs::verify(msg, &sig[..sig.len() - 1], b"", &pk));
        let mut long = sig.clone();
        long.push(0);
        assert!(!shrincs::verify(msg, &long, b"", &pk));
    }
    assert!(!shrincs::verify(msg, &[], b"", &pk));
    assert!(!shrincs::verify(msg, &sf, b"", &pk[..47]));
    assert!(!shrincs::verify(msg, &sf, &[0u8; 256], &pk));
    assert_eq!(
        shrincs::sign(msg, &[0u8; 256], &sk, Some(0), None),
        Err(shrincs::Error::ContextTooLong)
    );
    assert_eq!(
        shrincs::keygen(&[0u8; 48], [2, 5]),
        Err(shrincs::Error::InvalidFxmssStructure)
    );
    assert_eq!(
        shrincs::keygen(&[0u8; 48], [1, 65]),
        Err(shrincs::Error::InvalidFxmssStructure)
    );
    assert_eq!(
        shrincs::keygen(&[0u8; 48], [0, 0]),
        Err(shrincs::Error::InvalidFxmssStructure)
    );
}
