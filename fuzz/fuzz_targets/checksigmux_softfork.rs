//! Soft-fork safety of CHECKSIGMUX/SHRINCS: random leaf-0xc2 scripts built
//! from a token alphabet (flagged keys, sigops, flow control, OP_SUCCESS…)
//! with witnesses that may contain *valid* Schnorr and SHRINCS signatures.
//!
//! Properties, for every input:
//! * nothing panics;
//! * policy ⊆ consensus: accepted under policy ⇒ accepted by consensus;
//! * each new rule only restricts: accepted with SHRINCS defined ⇒ accepted
//!   with flag 0x01 reserved ⇒ accepted with no scheme defined ⇒ accepted
//!   with leaf 0xc2 unknown (no CHECKSIGMUX).
#![no_main]
use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use libfuzzer_sys::fuzz_target;
use secp256k1::Keypair;
use shorproof::flags::{self, Flags};
use shorproof::interpreter::{MUX_FLAG_SCHNORR, MUX_FLAG_SHRINCS, TAPROOT_LEAF_CHECKSIGMUX, tapleaf_hash};
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash_with_key_version};
use shorproof::{TxData, shrincs, verify_transaction};

struct Keys {
    schnorr: Keypair,
    pq_sk: [u8; shrincs::SECKEY_SIZE],
    pq_pk: [u8; shrincs::PUBKEY_SIZE],
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let mut b = [0u8; 32];
        b[31] = 9;
        let (pq_sk, pq_pk) = shrincs::keygen(&[0x21; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 4]).unwrap();
        Keys { schnorr: Keypair::from_secret_bytes(b).unwrap(), pq_sk, pq_pk }
    })
}

const OPS: [u8; 26] = [
    OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, OP_0, OP_1, 0x52, OP_DUP, OP_DROP, OP_SWAP, OP_ROT,
    OP_OVER, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_SIZE,
    OP_CHECKMULTISIG, OP_CODESEPARATOR, OP_CHECKTEMPLATEVERIFY, 0xcc, 0x50, OP_1ADD, OP_EQUAL,
];

fn push(s: &mut Vec<u8>, d: &[u8]) {
    push_data(s, d);
}

fn script_from(tokens: &[u8]) -> Vec<u8> {
    let k = keys();
    let mut s = Vec::new();
    let mut it = tokens.iter();
    while let Some(&t) = it.next() {
        match t % 40 {
            0..=2 => push(&mut s, &[&[MUX_FLAG_SCHNORR][..], &k.schnorr.x_only_public_key().0.to_byte_array()].concat()),
            3..=5 => push(&mut s, &[&[MUX_FLAG_SHRINCS][..], &k.pq_pk].concat()),
            6 => push(&mut s, &[0x7f; 33]), // reserved flag 0x7f
            7 => push(&mut s, &[MUX_FLAG_SCHNORR; 33][..32]), // Schnorr flag, 31-byte data
            8 => push(&mut s, &[]),
            9 => {
                let n = *it.next().unwrap_or(&1) as usize % 80;
                push(&mut s, &vec![0xab; n]);
            }
            x => s.push(OPS[(x as usize - 10) % OPS.len()]),
        }
    }
    s
}

fn tx() -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(900), script_pubkey: ScriptBuf::from_bytes(vec![OP_1]) }],
    }
}

fn verdict(tx: &Transaction, spent: &[TxOut], f: Flags) -> bool {
    verify_transaction(tx, spent, f).is_ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else { return };
    let cut = (split as usize).min(rest.len());
    let (script_tokens, wit_tokens) = rest.split_at(cut);
    let leaf = script_from(script_tokens);
    let tree = Tree::leaf_with_version(TAPROOT_LEAF_CHECKSIGMUX, leaf.clone());
    let spent = vec![TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&tree.hash())),
    }];
    let mut tx = tx();
    let txdata = TxData::new(&tx, spent.clone());
    let lh = tapleaf_hash(TAPROOT_LEAF_CHECKSIGMUX, &leaf);
    let msg = |kv: u8, ht: u8| {
        let spend = TaprootSpend { annex_hash: None, script_path: Some((lh, 0xffff_ffff)) };
        taproot_sighash_with_key_version(&tx, 0, ht, &spend, kv, &txdata)
    };
    let k = keys();
    let hts = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x00, 0x04];
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut it = wit_tokens.iter();
    while let (Some(&t), Some(&arg)) = (it.next(), it.next()) {
        if items.len() >= 8 {
            break;
        }
        let ht = hts[arg as usize % hts.len()];
        items.push(match t % 7 {
            0 => match msg(MUX_FLAG_SCHNORR, ht) {
                Some(m) => [&k.schnorr.sign_schnorr_no_aux_rand(&m).to_byte_array()[..], &[ht]].concat(),
                None => vec![1; 65],
            },
            1 => match msg(MUX_FLAG_SHRINCS, ht) {
                Some(m) => {
                    let state = if arg == 0xff { None } else { Some((arg as u64 >> 3) % 5) };
                    [shrincs::sign(&m, b"", &k.pq_sk, state, None).unwrap(), vec![ht]].concat()
                }
                None => vec![1; 549],
            },
            // A 0xc0-style signature (key_version 0, no hash_type byte).
            2 => match msg(0x00, 0x00) {
                Some(m) => k.schnorr.sign_schnorr_no_aux_rand(&m).to_byte_array().to_vec(),
                None => vec![],
            },
            3 => vec![],
            4 => vec![1],
            5 => vec![arg; arg as usize % 40],
            _ => [&[0xffu8][..], &[ht]].concat(), // claims a stateless SHRINCS signature
        });
    }
    items.push(leaf);
    items.push(tree.control_blocks().unwrap().remove(0));
    tx.input[0].witness = Witness::from_slice(&items);

    let full = flags::MANDATORY | flags::P2MR | flags::CHECKTEMPLATEVERIFY | flags::CHECKSIGMUX
        | flags::MUX_SCHNORR | flags::MUX_SHRINCS;
    let policy = verdict(&tx, &spent, full | flags::STANDARD);
    let c_full = verdict(&tx, &spent, full);
    let c_no_pq = verdict(&tx, &spent, full & !flags::MUX_SHRINCS);
    let c_no_schemes = verdict(&tx, &spent, full & !(flags::MUX_SHRINCS | flags::MUX_SCHNORR));
    let c_no_mux = verdict(&tx, &spent, full & !(flags::MUX_SHRINCS | flags::MUX_SCHNORR | flags::CHECKSIGMUX));
    if std::env::var_os("SHORPROOF_FUZZ_STATS").is_some() {
        eprintln!("STATS full={c_full} policy={policy} no_pq={c_no_pq} no_schemes={c_no_schemes}");
    }
    assert!(!policy || c_full, "policy accepted what consensus rejects");
    assert!(!c_full || c_no_pq, "defining SHRINCS made something valid");
    assert!(!c_no_pq || c_no_schemes, "defining Schnorr 0x02 made something valid");
    assert!(!c_no_schemes || c_no_mux, "CHECKSIGMUX made something valid");
    assert!(c_no_mux, "unknown leaf version must succeed");
});
