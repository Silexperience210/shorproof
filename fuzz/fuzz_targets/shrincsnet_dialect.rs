//! The SHRINCSnet dialect: random scripts in a PQC (0xc2) or ECC (0xc4) leaf
//! of a two-leaf P2MR tree, from a token alphabet of every key type (valid,
//! malformed, unknown) and opcodes, with witnesses that may hold valid
//! SHRINCS, hybrid and P-521 signatures. Properties: no panic; policy ⊆
//! consensus; the Tripwire only restricts, and only spends through 0xc4.
#![no_main]
use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use libfuzzer_sys::fuzz_target;
use secp256k1::Keypair;
use shorproof::flags;
use shorproof::interpreter::tapleaf_hash;
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash_with_key_version};
use shorproof::{TxData, p521, shrincs, verify_transaction};

struct Keys {
    secp: Keypair,
    p521_sk: [u8; 66],
    p521_pk: [u8; 66],
    pq_sk: [u8; shrincs::SECKEY_SIZE],
    pq_pk: [u8; shrincs::PUBKEY_SIZE],
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let mut b = [0u8; 32];
        b[31] = 5;
        let mut p = [0u8; 66];
        p[65] = 9;
        let (pq_sk, pq_pk) = shrincs::keygen(&[0x31; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 3]).unwrap();
        Keys { secp: Keypair::from_secret_bytes(b).unwrap(), p521_sk: p, p521_pk: p521::pubkey(&p).unwrap(), pq_sk, pq_pk }
    })
}

fn key_bytes(t: u8) -> Vec<u8> {
    let k = keys();
    let x = k.secp.x_only_public_key().0.to_byte_array();
    match t % 9 {
        0 => [&[0x01][..], &k.pq_pk].concat(),
        1 => [&[0x03][..], &k.pq_pk, &k.p521_pk].concat(),
        2 => [&[0x07][..], &k.pq_pk, &k.p521_pk, &x].concat(),
        3 => k.p521_pk.to_vec(),
        4 => [&k.p521_pk[..], &x].concat(),
        5 => [&[0x01][..], &k.pq_pk, &[0]].concat(), // malformed in 0xc2
        6 => vec![0x02; 67],                         // unknown type
        7 => vec![0x05; 65],
        _ => vec![],
    }
}

const OPS: [u8; 16] = [
    OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, OP_0, OP_1, OP_DUP, OP_DROP, OP_SWAP, OP_NUMEQUAL,
    OP_IF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_CHECKMULTISIG, 0x50, OP_NOT,
];

fuzz_target!(|data: &[u8]| {
    let [leaf_sel, split, rest @ ..] = data else { return };
    let leaf_version = if leaf_sel & 1 == 0 { 0xc2 } else { 0xc4 };
    let cut = (*split as usize).min(rest.len());
    let (stoks, wtoks) = rest.split_at(cut);
    let mut script = Vec::new();
    let mut key_seq = Vec::new();
    for &t in stoks {
        if t < 0x60 {
            let kb = key_bytes(t);
            key_seq.push(t % 9);
            push_data(&mut script, &kb);
        } else {
            script.push(OPS[t as usize % OPS.len()]);
        }
    }
    let other = Tree::leaf_with_version(0xc2, vec![OP_0]);
    let tree = Tree::branch(Tree::leaf_with_version(leaf_version, script.clone()), other);
    let cb = tree.control_blocks().unwrap().remove(0);
    let spent = vec![TxOut { value: Amount::from_sat(5000), script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&tree.hash())) }];
    let mut tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 1 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() }],
        output: vec![TxOut { value: Amount::from_sat(4000), script_pubkey: ScriptBuf::from_bytes(vec![OP_1]) }],
    };
    let txdata = TxData::new(&tx, spent.clone());
    let lh = tapleaf_hash(leaf_version, &script);
    let sighash = |kv: u8, ht: u8| {
        let spend = TaprootSpend { annex_hash: None, script_path: Some((lh, 0xffff_ffff)) };
        taproot_sighash_with_key_version(&tx, 0, ht, &spend, kv, &txdata)
    };
    let k = keys();
    let hts = [0x01, 0x02, 0x03, 0x81, 0x83, 0x00];
    let mut items = Vec::new();
    for pair in wtoks.chunks_exact(2).take(6) {
        let (t, arg) = (pair[0], pair[1]);
        let ht = hts[arg as usize % hts.len()];
        let ty = key_seq.get(t as usize % key_seq.len().max(1)).copied().unwrap_or(0);
        let item = match t % 4 {
            0 => vec![],
            1 => vec![arg; arg as usize % 70],
            _ => {
                // A valid signature for key type `ty` in this leaf.
                let (kv, parts) = match ty {
                    0 => (0x01, 1),
                    1 => (0x03, 2),
                    2 => (0x07, 3),
                    3 => (0x00, 4),
                    4 => (0x06, 5),
                    _ => (0x01, 1),
                };
                match sighash(kv, if parts >= 4 && ht == 0 { 0 } else { ht.max(1) }) {
                    None => vec![1; 600],
                    Some(m) => {
                        let mut sig = Vec::new();
                        let mut msg = m.to_vec();
                        if parts == 3 || parts == 5 {
                            let s = k.secp.sign_schnorr_no_aux_rand(&m).to_byte_array();
                            sig.extend(s);
                            msg.extend(s);
                        }
                        if parts >= 2 {
                            let s = p521::sign(&k.p521_sk, &msg).unwrap();
                            sig.extend(s);
                            msg.extend(s);
                        }
                        if parts <= 3 {
                            sig.extend(shrincs::sign(&msg, b"", &k.pq_sk, Some((arg as u64) % 4), None).unwrap());
                        }
                        if parts <= 3 || ht != 0 {
                            sig.push(ht.max(1));
                        }
                        sig
                    }
                }
            }
        };
        items.push(item);
    }
    items.push(script);
    items.push(cb);
    tx.input[0].witness = Witness::from_slice(&items);
    let consensus = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    let c = verify_transaction(&tx, &spent, consensus).is_ok();
    let p = verify_transaction(&tx, &spent, consensus | flags::STANDARD).is_ok();
    let t = verify_transaction(&tx, &spent, consensus | flags::P2MR_ECC_DISABLED).is_ok();
    if std::env::var_os("SHORPROOF_FUZZ_STATS").is_some() {
        eprintln!("STATS leaf={leaf_version:#x} consensus={c} policy={p}");
    }
    assert!(!p || c, "policy accepted what consensus rejects");
    assert!(!t || c, "the Tripwire made something valid");
    if leaf_version == 0xc2 {
        assert_eq!(t, c, "the Tripwire changed a PQC-leaf spend");
    } else {
        assert!(!t, "a 0xc4 spend survived the Tripwire");
    }
});
