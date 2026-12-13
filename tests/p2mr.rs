//! BIP-360 (P2MR) conformance, using the official vectors from bitcoin/bips
//! (`bip-0360/ref-impl/common/tests/data` @ c1adae9), plus P2MR + CTV/CSFS.
#![allow(clippy::cloned_ref_to_slice_refs)]

use bitcoin::absolute::LockTime;
use bitcoin::address::KnownHrp;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use secp256k1::Keypair;
use serde_json::Value;

use shorproof::error::ScriptError;
use shorproof::flags::{self, Flags};
use shorproof::forks::Config;
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash};
use shorproof::{TxData, VerifyError, ctv, verify_transaction};

const P2MR_ON: Flags = flags::MANDATORY | flags::P2MR;

fn load(name: &str) -> Value {
    let p = format!("{}/tests/data/bip360/{name}", env!("CARGO_MANIFEST_DIR"));
    // The depth-128 tree vector nests deeper than serde_json's default limit.
    let text = std::fs::read_to_string(p).unwrap();
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    serde::Deserialize::deserialize(&mut de).unwrap()
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn tree_from_json(v: &Value) -> Tree {
    match v {
        Value::Object(o) => Tree::Leaf {
            version: o["leafVersion"].as_u64().unwrap() as u8,
            script: h(o["script"].as_str().unwrap()),
        },
        Value::Array(a) => {
            assert_eq!(a.len(), 2, "binary trees only");
            Tree::branch(tree_from_json(&a[0]), tree_from_json(&a[1]))
        }
        _ => panic!("bad tree"),
    }
}

fn utxos(v: &Value) -> Vec<TxOut> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: Amount::from_sat(u["amountSats"].as_u64().unwrap()),
            script_pubkey: ScriptBuf::from_bytes(h(u["scriptPubKey"].as_str().unwrap())),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Construction vectors
// ---------------------------------------------------------------------------

fn check_construction(file: &str) -> usize {
    let mut n = 0;
    for tv in load(file)["test_vectors"].as_array().unwrap() {
        let id = tv["id"].as_str().unwrap();
        let given = &tv["given"];
        // Error vectors are wallet-side misuse (internal key, empty tree): no output to build.
        if tv["expected"].get("error").is_some() || given["scriptTree"].is_null() {
            continue;
        }
        let tree = tree_from_json(&given["scriptTree"]);
        let inter = &tv["intermediary"];
        let leaf_hashes: Vec<String> = tree
            .leaves()
            .iter()
            .map(|(v, s)| hex::encode(shorproof::interpreter::tapleaf_hash(v & 0xfe, s)))
            .collect();
        let want: Vec<String> = inter["leafHashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert_eq!(leaf_hashes, want, "{id}: leaf hashes");
        let root = tree.hash();
        assert_eq!(
            hex::encode(root),
            inter["merkleRoot"].as_str().unwrap(),
            "{id}: root"
        );
        let exp = &tv["expected"];
        assert_eq!(
            hex::encode(p2mr::script_pubkey(&root)),
            exp["scriptPubKey"].as_str().unwrap(),
            "{id}: spk"
        );
        assert_eq!(
            p2mr::address(&root, KnownHrp::Mainnet),
            exp["bip350Address"].as_str().unwrap(),
            "{id}: address"
        );
        let cbs: Vec<String> = tree
            .control_blocks()
            .unwrap()
            .iter()
            .map(hex::encode)
            .collect();
        let want_cbs: Vec<String> = exp["scriptPathControlBlocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert_eq!(cbs, want_cbs, "{id}: control blocks");
        n += 1;
    }
    n
}

#[test]
fn bip360_construction_vectors() {
    let a = check_construction("p2mr_construction.json");
    let b = check_construction("p2mr_pqc_construction.json");
    eprintln!("[bip360 construction] {a} + {b} trees");
    assert!(a >= 5 && b >= 3);
}

// ---------------------------------------------------------------------------
// Spending vectors
// ---------------------------------------------------------------------------

#[test]
fn bip360_valid_spends_and_sighashes() {
    let data = load("p2mr_spending.json");
    let (mut inputs, mut sighashes) = (0, 0);
    for group in data["scriptPathSpending"].as_array().unwrap() {
        let spent = utxos(&group["given"]["utxosSpent"]);
        let signed: Transaction =
            deserialize(&h(group["auxiliary"]["fullySignedTx"].as_str().unwrap())).unwrap();

        // Every input is valid under BIP-360...
        assert_eq!(verify_transaction(&signed, &spent, P2MR_ON), Ok(()));
        // ...and also before activation (witness v2 is anyone-can-spend): a soft fork.
        assert_eq!(
            verify_transaction(&signed, &spent, flags::MANDATORY),
            Ok(())
        );
        // Today's policy refuses to relay it until activation.
        assert!(matches!(
            verify_transaction(&signed, &spent, flags::STANDARD),
            Err(VerifyError::Script {
                error: ScriptError::DiscourageUpgradableWitnessProgram,
                ..
            })
        ));

        let txdata = TxData::new(&signed, spent.clone());
        for inp in group["inputSpending"].as_array().unwrap() {
            inputs += 1;
            let g = &inp["given"];
            let idx = g["txinIndex"].as_u64().unwrap() as usize;
            let expected_witness: Vec<Vec<u8>> = inp["expected"]["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| h(w.as_str().unwrap()))
                .collect();
            let actual: Vec<Vec<u8>> = signed.input[idx]
                .witness
                .iter()
                .map(|w| w.to_vec())
                .collect();
            assert_eq!(actual, expected_witness, "input {idx}: witness");

            let Some(want) = inp["intermediary"]["sigHash"].as_str() else {
                continue;
            };
            let hash_type = g["hashType"].as_u64().unwrap() as u8;
            let leaf_hash: [u8; 32] = h(inp["intermediary"]["leafHash"].as_str().unwrap())
                .try_into()
                .unwrap();
            let annex_hash = g["annex"].as_str().map(|a| {
                let a = h(a);
                let mut ser = vec![a.len() as u8];
                ser.extend(a);
                bitcoin::hashes::sha256::Hash::hash(&ser).to_byte_array()
            });
            let spend = TaprootSpend {
                annex_hash,
                script_path: Some((leaf_hash, 0xffff_ffff)),
            };
            let got = taproot_sighash(&signed, idx, hash_type, &spend, &txdata).unwrap();
            assert_eq!(hex::encode(got), want, "input {idx}: sighash");
            sighashes += 1;
        }
    }
    eprintln!("[bip360 spending] {inputs} inputs valid, {sighashes} sighashes match");
}

#[test]
fn bip360_invalid_spends() {
    use ScriptError as E;
    let data = load("p2mr_spending.json");
    let expect = |id: &str| match id {
        "p2mr_spend_invalid_signature" => E::SchnorrSig,
        "p2mr_spend_tampered_merkle_path" => E::WitnessProgramMismatch,
        "p2mr_spend_control_byte_low_bit_zero" => E::P2mrInvalidControlByte,
        "p2mr_spend_single_witness_element" | "p2mr_spend_two_elements_ending_in_annex" => {
            E::WitnessProgramMismatch
        }
        "p2mr_spend_control_block_too_deep"
        | "p2mr_spend_empty_control_block"
        | "p2mr_spend_control_block_bad_length" => E::TaprootWrongControlSize,
        "p2mr_spend_empty_witness" => E::WitnessProgramWitnessEmpty,
        "p2mr_spend_undefined_hash_type" => E::SchnorrSigHashtype,
        "p2mr_spend_depth_zero_missing_signature" => E::InvalidStackOperation,
        other => panic!("unmapped vector {other}"),
    };
    let mut n = 0;
    for tv in data["invalidSpending"].as_array().unwrap() {
        let id = tv["id"].as_str().unwrap();
        let tx: Transaction = deserialize(&h(tv["given"]["rawTx"].as_str().unwrap())).unwrap();
        let spent = utxos(&Value::Array(vec![tv["given"]["utxoSpent"].clone()]));
        assert_eq!(
            verify_transaction(&tx, &spent, P2MR_ON),
            Err(VerifyError::Script {
                input: 0,
                error: expect(id)
            }),
            "{id}"
        );
        assert_eq!(
            verify_transaction(&tx, &spent, flags::MANDATORY),
            Ok(()),
            "{id}: pre-activation"
        );
        n += 1;
    }
    assert_eq!(n, 11);
}

// ---------------------------------------------------------------------------
// P2MR as the bag: secp256k1, CTV and CSFS leaves in one output
// ---------------------------------------------------------------------------

fn keypair(n: u8) -> Keypair {
    let mut sk = [0u8; 32];
    sk[31] = n;
    Keypair::from_secret_bytes(sk).unwrap()
}

fn unsigned_spend() -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x44; 32]),
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::from_bytes(vec![OP_1]),
        }],
    }
}

/// One P2MR output, three spending paths:
/// 0. `<secp256k1 key> CHECKSIG`        — today's signatures, no key exposed at rest
/// 1. `<ctv hash> CTV`                   — pre-committed spend (vault / congestion control)
/// 2. `CTV <key> CSFS`                   — rebindable signature over a template (LN-Symmetry)
#[test]
fn p2mr_bag_secp256k1_ctv_csfs() {
    let alice = keypair(21);
    let bob = keypair(22);
    let template = ctv::template_hash(&unsigned_spend(), 0);

    let mut l0 = Vec::new();
    push_data(&mut l0, &alice.x_only_public_key().0.to_byte_array());
    l0.push(OP_CHECKSIG);
    let mut l1 = Vec::new();
    push_data(&mut l1, &template);
    l1.push(OP_CHECKTEMPLATEVERIFY);
    let mut l2 = vec![OP_CHECKTEMPLATEVERIFY];
    push_data(&mut l2, &bob.x_only_public_key().0.to_byte_array());
    l2.push(OP_CHECKSIGFROMSTACK);

    let tree = Tree::balanced(vec![
        Tree::leaf(l0.clone()),
        Tree::leaf(l1.clone()),
        Tree::leaf(l2.clone()),
    ])
    .unwrap();
    let root = tree.hash();
    let cbs = tree.control_blocks().unwrap();
    let spent = vec![TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&root)),
    }];
    let all_on = Config::from_toml("[forks]\nbip119 = true\nbip348 = true\nbip360 = true\n")
        .unwrap()
        .consensus_flags(0);

    let spend_with = |items: Vec<Vec<u8>>, script: &[u8], cb: &[u8], tx: &Transaction| {
        let mut tx = tx.clone();
        let mut w = items;
        w.push(script.to_vec());
        w.push(cb.to_vec());
        tx.input[0].witness = Witness::from_slice(&w);
        verify_transaction(&tx, &spent, all_on)
    };
    let base = unsigned_spend();

    // Path 0: secp256k1 Schnorr signature (BIP-342 sighash, ext_flag = 1).
    let txdata = TxData::new(&base, spent.clone());
    let leaf0 = shorproof::interpreter::tapleaf_hash(0xc0, &l0);
    let msg = taproot_sighash(
        &base,
        0,
        0,
        &TaprootSpend {
            annex_hash: None,
            script_path: Some((leaf0, 0xffff_ffff)),
        },
        &txdata,
    )
    .unwrap();
    let sig = alice
        .sign_schnorr_no_aux_rand(&msg)
        .to_byte_array()
        .to_vec();
    assert_eq!(spend_with(vec![sig.clone()], &l0, &cbs[0], &base), Ok(()));
    let wrong = bob.sign_schnorr_no_aux_rand(&msg).to_byte_array().to_vec();
    assert!(spend_with(vec![wrong], &l0, &cbs[0], &base).is_err());

    // Path 1: CTV.
    assert_eq!(spend_with(vec![], &l1, &cbs[1], &base), Ok(()));
    let mut changed = base.clone();
    changed.output[0].value = Amount::from_sat(39_999);
    assert_eq!(
        spend_with(vec![], &l1, &cbs[1], &changed),
        Err(VerifyError::Script {
            input: 0,
            error: ScriptError::TemplateMismatch
        })
    );

    // Path 2: CTV + CSFS.
    let bsig = bob
        .sign_schnorr_no_aux_rand(&template)
        .to_byte_array()
        .to_vec();
    assert_eq!(
        spend_with(vec![bsig, template.to_vec()], &l2, &cbs[2], &base),
        Ok(())
    );

    // A leaf must be proven with its own control block.
    assert_eq!(
        spend_with(vec![], &l1, &cbs[0], &base),
        Err(VerifyError::Script {
            input: 0,
            error: ScriptError::WitnessProgramMismatch
        })
    );

    // Nothing in the output reveals a public key: the scriptPubKey is just the root.
    assert_eq!(spent[0].script_pubkey.len(), 34);
    eprintln!(
        "[p2mr bag] address {}",
        p2mr::address(&root, KnownHrp::Mainnet)
    );
}
