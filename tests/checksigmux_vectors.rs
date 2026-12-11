//! Shareable CHECKSIGMUX (leaf 0xc2 in P2MR) test vectors:
//! `tests/data/checksigmux/vectors.json`.
//!
//! The pqc-workgroup drafts list their test vectors as "[TBD]". This file
//! gives other implementations complete transactions to check against: each
//! case is a signed transaction, its spent outputs, the script flags, and the
//! expected result (`"OK"` or a Core-style error name). Flag 0x02 follows the
//! "Multi-Scheme Flag 0x02" draft (with the parent draft's mandatory
//! hash_type byte); flag 0x01 for SHRINCS is **experimental** (not assigned by
//! any BIP).
//!
//! Every expected result below is written by hand. The generator refuses to
//! write the file if the engine disagrees with one. Regenerate with
//! `SHORPROOF_REGEN_VECTORS=1 cargo test --release --test checksigmux_vectors`.
//! Without the variable, the test replays the file and checks that a fresh
//! generation is byte-identical (everything is deterministic).

use bitcoin::absolute::LockTime;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use secp256k1::Keypair;
use serde_json::{Value, json};

use shorproof::flags::{self, Flags};
use shorproof::interpreter::{
    MUX_FLAG_SCHNORR, MUX_FLAG_SHRINCS, TAPROOT_LEAF_CHECKSIGMUX, tapleaf_hash,
};
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash_with_key_version};
use shorproof::{TxData, VerifyError, shrincs, verify_transaction};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/checksigmux/vectors.json"
);

fn push(d: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    push_data(&mut v, d);
    v
}

fn key(flag: u8, data: &[u8]) -> Vec<u8> {
    [&[flag][..], data].concat()
}

fn flag_names(f: Flags) -> String {
    flags::NAMES
        .iter()
        .filter(|(_, b)| f & b != 0)
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(",")
}

const BASE: Flags = flags::MANDATORY | flags::P2MR;
const MUX: Flags = BASE | flags::CHECKSIGMUX | flags::MUX_SCHNORR | flags::MUX_SHRINCS;

struct Gen {
    schnorr: Keypair,
    pq_sk: [u8; shrincs::SECKEY_SIZE],
    pq_pk: [u8; shrincs::PUBKEY_SIZE],
    cases: Vec<Value>,
}

impl Gen {
    fn new() -> Self {
        let mut sk = [0u8; 32];
        sk[31] = 3;
        // Unbalanced depth 4: stateful signatures for counters 0..=4.
        let (pq_sk, pq_pk) =
            shrincs::keygen(&[0x11; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 4]).unwrap();
        Gen {
            schnorr: Keypair::from_secret_bytes(sk).unwrap(),
            pq_sk,
            pq_pk,
            cases: vec![],
        }
    }

    fn sk(&self) -> Vec<u8> {
        key(
            MUX_FLAG_SCHNORR,
            &self.schnorr.x_only_public_key().0.to_byte_array(),
        )
    }

    fn pk(&self) -> Vec<u8> {
        key(MUX_FLAG_SHRINCS, &self.pq_pk)
    }

    fn tx(&self) -> Transaction {
        Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0x0c; 32]),
                    vout: 2,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffe),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::from_bytes(vec![OP_1]),
            }],
        }
    }

    fn msg(
        &self,
        tx: &Transaction,
        spent: &[TxOut],
        leaf: &[u8],
        key_version: u8,
        ht: u8,
    ) -> [u8; 32] {
        let spend = TaprootSpend {
            annex_hash: None,
            script_path: Some((tapleaf_hash(TAPROOT_LEAF_CHECKSIGMUX, leaf), 0xffff_ffff)),
        };
        taproot_sighash_with_key_version(
            tx,
            0,
            ht,
            &spend,
            key_version,
            &TxData::new(tx, spent.to_vec()),
        )
        .unwrap()
    }

    fn schnorr_sig(&self, m: &[u8; 32], ht: u8) -> Vec<u8> {
        [
            &self.schnorr.sign_schnorr_no_aux_rand(m).to_byte_array()[..],
            &[ht],
        ]
        .concat()
    }

    fn pq_sig(&self, m: &[u8; 32], state: Option<u64>, ht: u8) -> Vec<u8> {
        [
            shrincs::sign(m, b"", &self.pq_sk, state, None).unwrap(),
            vec![ht],
        ]
        .concat()
    }

    /// Adds one case. `make_items` gets (tx, spent outputs, leaf) and returns
    /// the witness items below the leaf script and control block.
    fn case(
        &mut self,
        comment: &str,
        leaf: Vec<u8>,
        flags: Flags,
        expected: &str,
        make_items: impl Fn(&Gen, &Transaction, &[TxOut], &[u8]) -> Vec<Vec<u8>>,
    ) {
        let tree = Tree::leaf_with_version(TAPROOT_LEAF_CHECKSIGMUX, leaf.clone());
        let cb = tree.control_blocks().unwrap().remove(0);
        let spent = vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&tree.hash())),
        }];
        let mut tx = self.tx();
        let mut items = make_items(self, &tx, &spent, &leaf);
        items.push(leaf);
        items.push(cb);
        tx.input[0].witness = Witness::from_slice(&items);
        let got = match verify_transaction(&tx, &spent, flags) {
            Ok(()) => "OK".to_string(),
            Err(VerifyError::Script { error, .. }) => error.name().to_string(),
            Err(e) => panic!("{comment}: {e:?}"),
        };
        assert_eq!(
            got, expected,
            "engine disagrees with the hand-written expectation: {comment}"
        );
        self.cases.push(json!({
            "comment": comment,
            "tx": hex::encode(serialize(&tx)),
            "prevouts": spent.iter().map(|o| json!({
                "amount": o.value.to_sat(),
                "scriptPubKey": hex::encode(o.script_pubkey.as_bytes()),
            })).collect::<Vec<_>>(),
            "flags": flag_names(flags),
            "expected": expected,
        }));
    }
}

fn generate() -> String {
    let mut g = Gen::new();
    let pq = [&push(&g.pk())[..], &[OP_CHECKSIG]].concat();
    let schnorr = [&push(&g.sk())[..], &[OP_CHECKSIG]].concat();
    let hybrid = [
        &push(&g.sk())[..],
        &[OP_CHECKSIGVERIFY],
        &push(&g.pk()),
        &[OP_CHECKSIG],
    ]
    .concat();
    let either = [
        &push(&g.sk())[..],
        &[OP_CHECKSIG],
        &push(&g.pk()),
        &[OP_CHECKSIGADD, OP_1, OP_NUMEQUAL],
    ]
    .concat();

    // --- SHRINCS (flag 0x01, experimental) ---
    for (state, ht, what) in [
        (
            Some(0),
            0x01,
            "stateful counter 0 (548-byte signature), SIGHASH_ALL",
        ),
        (
            Some(4),
            0x03,
            "stateful counter 4 (deepest leaf), SIGHASH_SINGLE",
        ),
        (
            Some(2),
            0x81,
            "stateful counter 2, SIGHASH_ALL|ANYONECANPAY",
        ),
        (None, 0x02, "stateless (5777-byte signature), SIGHASH_NONE"),
    ] {
        g.case(
            &format!("SHRINCS {what}"),
            pq.clone(),
            MUX,
            "OK",
            |g, tx, sp, l| vec![g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, ht), state, ht)],
        );
    }
    g.case(
        "SHRINCS: hash_type 0x00 is invalid in leaf 0xc2",
        pq.clone(),
        MUX,
        "MUX_SIG_HASHTYPE",
        |g, tx, sp, l| vec![g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x01), Some(0), 0x00)],
    );
    g.case(
        "SHRINCS: undefined hash_type 0x04",
        pq.clone(),
        MUX,
        "MUX_SIG_HASHTYPE",
        |g, tx, sp, l| vec![g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x01), Some(0), 0x04)],
    );
    g.case(
        "SHRINCS: message built with key_version 0x00 instead of the flag",
        pq.clone(),
        MUX,
        "MUX_SIG",
        |g, tx, sp, l| vec![g.pq_sig(&g.msg(tx, sp, l, 0x00, 0x01), Some(0), 0x01)],
    );
    g.case(
        "SHRINCS: signature for another hash_type",
        pq.clone(),
        MUX,
        "MUX_SIG",
        |g, tx, sp, l| vec![g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x02), Some(0), 0x01)],
    );
    g.case(
        "SHRINCS: empty signature makes CHECKSIG push false",
        pq.clone(),
        MUX,
        "EVAL_FALSE",
        |_, _, _, _| vec![vec![]],
    );
    g.case(
        "SHRINCS: an exhausted budget wins over a bad signature (2-byte sig claiming stateless, cost 1500)",
        pq.clone(),
        MUX,
        "TAPSCRIPT_VALIDATION_WEIGHT",
        |_, _, _, _| vec![vec![0xff, 0x01]],
    );

    // --- Schnorr (flag 0x02) ---
    g.case(
        "Schnorr 0x02: 64-byte signature + SIGHASH_ALL byte",
        schnorr.clone(),
        MUX,
        "OK",
        |g, tx, sp, l| vec![g.schnorr_sig(&g.msg(tx, sp, l, MUX_FLAG_SCHNORR, 0x01), 0x01)],
    );
    g.case(
        "Schnorr 0x02: bare 64-byte signature (no hash_type byte) fails under the parent draft's framing",
        schnorr.clone(),
        MUX,
        "MUX_SIG",
        |g, tx, sp, l| {
            // A 64-byte BIP-340 signature whose last byte is set to 0x01, so it
            // parses as 63 bytes of signature_data + SIGHASH_ALL: not 64 bytes.
            let m = g.msg(tx, sp, l, MUX_FLAG_SCHNORR, 0x01);
            let mut sig = g.schnorr.sign_schnorr_no_aux_rand(&m).to_byte_array().to_vec();
            *sig.last_mut().unwrap() = 0x01;
            vec![sig]
        },
    );

    // --- Combinations ---
    g.case(
        "hybrid Schnorr + SHRINCS: both valid",
        hybrid.clone(),
        MUX,
        "OK",
        |g, tx, sp, l| {
            vec![
                g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x01), Some(1), 0x01),
                g.schnorr_sig(&g.msg(tx, sp, l, MUX_FLAG_SCHNORR, 0x01), 0x01),
            ]
        },
    );
    g.case(
        "hybrid: Schnorr half missing",
        hybrid.clone(),
        MUX,
        "CHECKSIGVERIFY",
        |g, tx, sp, l| {
            vec![
                g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x01), Some(1), 0x01),
                vec![],
            ]
        },
    );
    g.case(
        "hybrid: SHRINCS half missing",
        hybrid,
        MUX,
        "EVAL_FALSE",
        |g, tx, sp, l| {
            vec![
                vec![],
                g.schnorr_sig(&g.msg(tx, sp, l, MUX_FLAG_SCHNORR, 0x01), 0x01),
            ]
        },
    );
    g.case(
        "1-of-2 with CHECKSIGADD: SHRINCS only",
        either.clone(),
        MUX,
        "OK",
        |g, tx, sp, l| {
            vec![
                g.pq_sig(&g.msg(tx, sp, l, MUX_FLAG_SHRINCS, 0x01), Some(3), 0x01),
                vec![],
            ]
        },
    );
    g.case(
        "1-of-2 with CHECKSIGADD: no signature",
        either,
        MUX,
        "EVAL_FALSE",
        |_, _, _, _| vec![vec![], vec![]],
    );

    // --- Reserved flags, activation, limits ---
    let reserved = [&push(&key(0x7f, &[0xab; 40]))[..], &[OP_CHECKSIG]].concat();
    g.case(
        "reserved flag 0x7f: succeeds unconditionally (consensus)",
        reserved.clone(),
        MUX,
        "OK",
        |_, _, _, _| vec![vec![0x5a; 10]],
    );
    g.case(
        "reserved flag 0x7f: refused by policy",
        reserved,
        MUX | flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
        "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
        |_, _, _, _| vec![vec![0x5a; 10]],
    );
    g.case(
        "flag 0x01 before SHRINCS is defined: reserved, junk signature succeeds",
        pq.clone(),
        BASE | flags::CHECKSIGMUX | flags::MUX_SCHNORR,
        "OK",
        |_, _, _, _| vec![vec![0x5a; 10]],
    );
    g.case(
        "leaf 0xc2 before CHECKSIGMUX: unknown leaf version, anyone can spend",
        pq,
        BASE,
        "OK",
        |_, _, _, _| vec![vec![0x5a; 10]],
    );
    g.case(
        "empty public key fails",
        [&[OP_0][..], &[OP_CHECKSIG]].concat(),
        MUX,
        "PUBKEYTYPE",
        |_, _, _, _| vec![vec![0x01; 2]],
    );
    g.case(
        "6000-byte stack element is allowed",
        vec![OP_DROP, OP_1],
        MUX,
        "OK",
        |_, _, _, _| vec![vec![7; 6000]],
    );
    g.case(
        "6001-byte stack element is not",
        vec![OP_DROP, OP_1],
        MUX,
        "PUSH_SIZE",
        |_, _, _, _| vec![vec![7; 6001]],
    );

    let doc = json!({
        "description": "CHECKSIGMUX (leaf version 0xc2) inside BIP-360 P2MR. Flag 0x02 = BIP-340 Schnorr. \
                        Flag 0x01 = SHRINCS (EXPERIMENTAL, unassigned), SHRINCS ctx empty. \
                        Every signature is signature_data || hash_type; hash_type 0x00 invalid. \
                        Sigops cost: Schnorr 50, SHRINCS stateful 150 + leaf depth, stateless 1500 (experimental), \
                        debited after verification. Generated by shorproof tests/checksigmux_vectors.rs.",
        "flags_note": "Core-style flag names; CHECKSIGMUX, MUX_SCHNORR, MUX_SHRINCS and P2MR are shorproof's names for the new rules.",
        "cases": g.cases,
    });
    serde_json::to_string_pretty(&doc).unwrap() + "\n"
}

#[test]
fn checksigmux_vectors() {
    let fresh = generate();
    if std::env::var_os("SHORPROOF_REGEN_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(PATH).parent().unwrap()).unwrap();
        std::fs::write(PATH, &fresh).unwrap();
    }
    let file = std::fs::read_to_string(PATH).expect("run once with SHORPROOF_REGEN_VECTORS=1");
    assert_eq!(file, fresh, "vectors.json is stale: regenerate it");

    // Replay the file as an independent consumer would.
    let doc: Value = serde_json::from_str(&file).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    for c in cases {
        let tx: Transaction =
            deserialize(&hex::decode(c["tx"].as_str().unwrap()).unwrap()).unwrap();
        let spent: Vec<TxOut> = c["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| TxOut {
                value: Amount::from_sat(p["amount"].as_u64().unwrap()),
                script_pubkey: ScriptBuf::from_bytes(
                    hex::decode(p["scriptPubKey"].as_str().unwrap()).unwrap(),
                ),
            })
            .collect();
        let flags = flags::parse(c["flags"].as_str().unwrap()).unwrap();
        let got = match verify_transaction(&tx, &spent, flags) {
            Ok(()) => "OK".to_string(),
            Err(VerifyError::Script { error, .. }) => error.name().to_string(),
            Err(e) => format!("{e:?}"),
        };
        assert_eq!(got, c["expected"].as_str().unwrap(), "{}", c["comment"]);
    }
}
