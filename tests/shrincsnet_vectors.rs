//! Interoperability with SHRINCSnet (github.com/shrincsnet/bitcoin-dev,
//! branch 26-12-08-p2mr-shrincs-p521 @ d8b7845): its own test vectors.

use bitcoin::consensus::deserialize;
use bitcoin::{Transaction, TxOut};
use serde_json::Value;
use shorproof::flags;
use shorproof::{p521, shrincs, verify_transaction};

fn load(name: &str) -> Vec<Value> {
    let p = format!(
        "{}/tests/data/shrincsnet/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn shrincs_vectors() {
    let vs = load("shrincs_vectors.json");
    for (i, v) in vs.iter().enumerate() {
        let got = shrincs::verify(
            &h(&v["msg"]),
            &h(&v["sig"]),
            &h(&v["ctx"]),
            &h(&v["pubkey"]),
        );
        assert_eq!(
            got,
            v["valid"].as_bool().unwrap(),
            "vector {i}: {}",
            v["comment"]
        );
    }
    assert!(vs.len() >= 10);
}

#[test]
fn p521_schnorr_vectors() {
    let vs = load("p521_schnorr_vectors.json");
    for (i, v) in vs.iter().enumerate() {
        let got = p521::verify(&h(&v["sig"]), &h(&v["pubkey"]), &h(&v["msg"]));
        assert_eq!(
            got,
            v["valid"].as_bool().unwrap(),
            "vector {i}: {}",
            v["comment"]
        );
    }
    assert_eq!(vs.len(), 64);
}

/// Every spend of SHRINCSnet's functional test (`feature_p2mr.py`), with its
/// expected consensus and policy result, then again with the Tripwire tripped.
#[test]
fn p2mr_script_vectors() {
    let vs = load("p2mr_script_vectors.json");
    let consensus = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    let policy = consensus | flags::STANDARD;
    let (mut ok, mut ecc) = (0, 0);
    for (i, v) in vs.iter().enumerate() {
        let tx: Transaction = deserialize(&h(&v["tx"])).unwrap();
        let prevout: TxOut = deserialize(&h(&v["prevout"])).unwrap();
        assert_eq!(tx.input.len(), 1);
        let spent = [prevout];
        let label = format!("vector {i}: {}", v["comment"]);
        let c = verify_transaction(&tx, &spent, consensus);
        let p = verify_transaction(&tx, &spent, policy);
        assert_eq!(
            c.is_ok(),
            v["error"].is_null(),
            "{label} consensus: got {c:?}, want {}",
            v["error"]
        );
        assert_eq!(
            p.is_ok(),
            v["standard_error"].is_null(),
            "{label} policy: got {p:?}, want {}",
            v["standard_error"]
        );
        // Tripwire tripped: every spend through leaf 0xc4 fails, the rest is unchanged.
        let t = verify_transaction(&tx, &spent, consensus | flags::P2MR_ECC_DISABLED);
        let is_ecc = v["ecc"].as_bool().unwrap();
        assert_eq!(t.is_ok(), c.is_ok() && !is_ecc, "{label} tripwire");
        ok += c.is_ok() as usize;
        ecc += is_ecc as usize;
    }
    assert_eq!((vs.len(), ok, ecc), (152, 46, 49));
}

/// SHRINCSnet's secp256k1-hybrid vectors: keys re-derived from the secret
/// keys, the BIP-342 signature hash with `key_version`, each signature part
/// against its own message, and the full spend.
#[test]
fn p2mr_hybrid_secp256k1_vectors() {
    let path = format!(
        "{}/tests/data/shrincsnet/p2mr_hybrid_secp256k1_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let k = &d["keys"];
    let p521_sk: [u8; 66] = h(&k["p521_seckey"]).try_into().unwrap();
    assert_eq!(
        p521::pubkey(&p521_sk).unwrap().to_vec(),
        h(&k["p521_pubkey"])
    );
    let shrincs_sk: [u8; shrincs::SECKEY_SIZE] = h(&k["shrincs_seckey"]).try_into().unwrap();
    assert_eq!(
        shrincs::pubkey_from_seckey(&shrincs_sk).to_vec(),
        h(&k["shrincs_pubkey"])
    );
    let secp = secp256k1::Keypair::from_secret_bytes(h(&k["secp256k1_seckey"]).try_into().unwrap())
        .unwrap();
    assert_eq!(
        secp.x_only_public_key().0.to_byte_array().to_vec(),
        h(&k["secp256k1_pubkey"])
    );
    // Our test signer's P-521 signatures verify under their key too.
    assert!(p521::verify(
        &p521::sign(&p521_sk, b"shorproof").unwrap(),
        &h(&k["p521_pubkey"]),
        b"shorproof"
    ));

    let vs = d["vectors"].as_array().unwrap();
    let consensus = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    for v in vs {
        let label = v["comment"].as_str().unwrap();
        let tx: Transaction = deserialize(&h(&v["tx"])).unwrap();
        let spent: Vec<TxOut> = v["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| deserialize(&h(p)).unwrap())
            .collect();
        let idx = v["input_index"]
            .as_u64()
            .unwrap_or_else(|| v["input_index"].as_str().unwrap().parse().unwrap())
            as usize;
        assert_eq!(idx, 0);
        // Signature hash with key_version.
        let num = |x: &Value| {
            x.as_u64()
                .unwrap_or_else(|| x.as_str().unwrap().parse().unwrap()) as u8
        };
        let leaf_version = num(&v["leaf_version"]);
        let spend = shorproof::sighash::TaprootSpend {
            annex_hash: None,
            script_path: Some((
                shorproof::interpreter::tapleaf_hash(leaf_version, &h(&v["leaf_script"])),
                0xffff_ffff,
            )),
        };
        let unsigned: Transaction = deserialize(&h(&v["unsigned_tx"])).unwrap();
        let sighash = shorproof::sighash::taproot_sighash_with_key_version(
            &unsigned,
            0,
            num(&v["hash_type"]),
            &spend,
            num(&v["key_version"]),
            &shorproof::TxData::new(&unsigned, spent.clone()),
        )
        .unwrap();
        assert_eq!(sighash.to_vec(), h(&v["sighash"]), "{label}: sighash");
        let res = verify_transaction(&tx, &spent, consensus);
        let want_ok = v["error"].is_null() || v["error"].as_str() == Some("None");
        assert_eq!(
            res.is_ok(),
            want_ok,
            "{label}: got {res:?}, want {}",
            v["error"]
        );
        if want_ok {
            // Each part verifies on its own message.
            if let (Some(sig), Some(msg)) = (v["p521_sig"].as_str(), v["p521_msg"].as_str()) {
                assert!(
                    p521::verify(
                        &hex::decode(sig).unwrap(),
                        &h(&k["p521_pubkey"]),
                        &hex::decode(msg).unwrap()
                    ),
                    "{label}: P-521 part"
                );
            }
            if let (Some(sig), Some(msg)) = (v["shrincs_sig"].as_str(), v["shrincs_msg"].as_str()) {
                assert!(
                    shrincs::verify(
                        &hex::decode(msg).unwrap(),
                        &hex::decode(sig).unwrap(),
                        b"",
                        &h(&k["shrincs_pubkey"])
                    ),
                    "{label}: SHRINCS part"
                );
            }
        }
    }
    assert_eq!(vs.len(), 8);
}

/// Transactions actually mined on SHRINCSnet (every P-521 leaf spend of the
/// sample, and PQC leaf spends from several heights): all valid under the
/// SHRINCSnet dialect, and each one invalid once a signature byte changes.
#[test]
fn mined_on_shrincsnet() {
    let path = format!(
        "{}/tests/data/shrincsnet/mined_sample.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let fl = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    let txs = d["txs"].as_array().unwrap();
    let mut ecc = 0;
    for t in txs {
        let tx: Transaction = deserialize(&h(&t["tx"])).unwrap();
        let spent: Vec<TxOut> = t["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| TxOut {
                value: bitcoin::Amount::from_sat(o["value"].as_u64().unwrap()),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(h(&o["spk"])),
            })
            .collect();
        assert_eq!(verify_transaction(&tx, &spent, fl), Ok(()), "{}", t["txid"]);
        let w = &tx.input[0].witness;
        ecc += (w[w.len() - 1][0] & 0xfe == 0xc4) as usize;
        let mut bad = tx.clone();
        let mut items: Vec<Vec<u8>> = w.iter().map(<[u8]>::to_vec).collect();
        items[0][10] ^= 1;
        bad.input[0].witness = bitcoin::Witness::from_slice(&items);
        assert!(
            verify_transaction(&bad, &spent, fl).is_err(),
            "{} tampered",
            t["txid"]
        );
        // Tripwire tripped: only the ECC-leaf spends become invalid.
        let tripped = verify_transaction(&tx, &spent, fl | flags::P2MR_ECC_DISABLED).is_ok();
        assert_eq!(
            tripped,
            w[w.len() - 1][0] & 0xfe != 0xc4,
            "{} tripwire",
            t["txid"]
        );
    }
    assert!(txs.len() >= 30 && ecc >= 3, "{} txs, {ecc} ECC", txs.len());
}

/// The Tripwire output: 34-byte P2MR script of two identical 0xc4 leaves
/// `<NUMS key> OP_CHECKSIG`; spending attempts reach the (unsatisfiable) key check.
#[test]
fn tripwire_output() {
    use shorproof::p2mr::{self, Tree};
    let key = p521::tripwire_key();
    let spk = p2mr::shrincsnet_tripwire_script_pubkey(&key);
    assert_eq!((spk.len(), spk[0], spk[1]), (34, 0x52, 0x20));
    let leaf = [&[66u8][..], &key, &[0xac]].concat();
    let tree = Tree::branch(
        Tree::leaf_with_version(0xc4, leaf.clone()),
        Tree::leaf_with_version(0xc4, leaf.clone()),
    );
    assert_eq!(p2mr::script_pubkey(&tree.hash()), spk);

    let spent = [TxOut {
        value: bitcoin::Amount::from_sat(1),
        script_pubkey: bitcoin::ScriptBuf::from_bytes(spk),
    }];
    let mut tx: Transaction = deserialize(&h(&Value::String(
        "02000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000015100000000".into(),
    )))
    .unwrap();
    let cb = tree.control_blocks().unwrap().remove(0);
    let fl = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    // Empty signature: the commitment checks out and CHECKSIG returns false.
    tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![], leaf.clone(), cb.clone()]);
    assert_eq!(
        verify_transaction(&tx, &spent, fl),
        Err(shorproof::VerifyError::Script {
            input: 0,
            error: shorproof::error::ScriptError::EvalFalse
        })
    );
    // A forged P-521 signature fails; after the trip, the leaf is disabled.
    tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![7; 132], leaf, cb]);
    assert!(verify_transaction(&tx, &spent, fl).is_err());
    assert_eq!(
        verify_transaction(&tx, &spent, fl | flags::P2MR_ECC_DISABLED),
        Err(shorproof::VerifyError::Script {
            input: 0,
            error: shorproof::error::ScriptError::P2mrEccDisabled
        })
    );
}
