//! Re-derive the message every mined SHRINCS signature commits to.
//!
//! For each P2MR input of the transactions in a `verify_blocks` sample, this
//! recomputes the BIP-341 sighash (with SHRINCSnet's `key_version`) from the
//! transaction, the spent output and the witness, and checks the signature
//! against it with [`shorproof::shrincs::verify`]. It is the path a signer
//! walks in reverse, so a clean run means shorproof can build and sign a P2MR
//! spend of its own.
//!
//! `cargo run --release --example p2mr_sigcheck -- tests/data/shrincsnet/mined_sample.json`

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use serde_json::Value;

use shorproof::interpreter::P2MR_PQC_KEY_SHRINCS;
use shorproof::opcodes::OP_CHECKSIG;
use shorproof::p2mr::Tree;
use shorproof::shrincs;
use shorproof::sighash::{TaprootSpend, TxData, tagged_hash, taproot_sighash_with_key_version};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// Walks a control block up to the merkle root it proves.
fn root_from_control_block(cb: &[u8], leaf_hash: [u8; 32]) -> [u8; 32] {
    let mut acc = leaf_hash;
    for sib in cb[1..].chunks(32) {
        let mut sib = <[u8; 32]>::try_from(sib).unwrap();
        if sib < acc {
            std::mem::swap(&mut sib, &mut acc);
        }
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&acc);
        data.extend_from_slice(&sib);
        acc = tagged_hash("TapBranch", &data);
    }
    acc
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "tests/data/shrincsnet/mined_sample.json".into());
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let (mut inputs, mut checked, mut rejected, mut skipped) = (0, 0, 0, 0);
    for t in doc["txs"].as_array().unwrap() {
        let tx: Transaction = deserialize(&h(t["tx"].as_str().unwrap())).unwrap();
        let spent: Vec<TxOut> = t["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| TxOut {
                value: Amount::from_sat(o["value"].as_u64().unwrap()),
                script_pubkey: ScriptBuf::from_bytes(h(o["spk"].as_str().unwrap())),
            })
            .collect();
        let txdata = TxData::new(&tx, spent.clone());
        for (i, input) in tx.input.iter().enumerate() {
            let spk = spent[i].script_pubkey.as_bytes();
            if !(spk.len() == 34 && spk[0] == 0x52 && spk[1] == 0x20) {
                continue;
            }
            inputs += 1;
            let w: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
            let annex = w.len() >= 3 && w.last().is_some_and(|e| e.first() == Some(&0x50));
            if annex {
                skipped += 1; // the annex hash is not recomputed here
                continue;
            }
            let (sig, script, cb) = (&w[0], &w[w.len() - 2], &w[w.len() - 1]);
            let leaf = Tree::leaf_with_version(cb[0] & 0xfe, script.clone()).hash();
            // The control block must lead back to the root in the output.
            if root_from_control_block(cb, leaf) != <[u8; 32]>::try_from(&spk[2..]).unwrap() {
                println!("tx {} input {i}: control block does not match", t["txid"]);
                rejected += 1;
                continue;
            }
            // Only the SHRINCS-only 0xc2 leaf here: <0x31 0x01 key> OP_CHECKSIG.
            let Some(key48) = script
                .strip_prefix(&[0x31, P2MR_PQC_KEY_SHRINCS])
                .and_then(|k| k.strip_suffix(&[OP_CHECKSIG]))
                .filter(|k| k.len() == 48)
            else {
                skipped += 1; // hybrid and P-521 keys: not this check
                continue;
            };
            let (&hash_type, sig) = sig.split_last().unwrap();
            let spend = TaprootSpend {
                annex_hash: None,
                script_path: Some((leaf, 0xffff_ffff)),
            };
            let msg = taproot_sighash_with_key_version(
                &tx,
                i,
                hash_type,
                &spend,
                P2MR_PQC_KEY_SHRINCS,
                &txdata,
            )
            .expect("hash type of a mined signature");
            if shrincs::verify(&msg, sig, b"", key48) {
                checked += 1;
            } else {
                println!(
                    "tx {} input {i}: SHRINCS signature does not verify over the recomputed sighash",
                    t["txid"]
                );
                rejected += 1;
            }
        }
    }
    println!(
        "{checked} SHRINCS signatures re-derived and verified, {rejected} mismatched, \
         {skipped} skipped (other key types), out of {inputs} P2MR inputs"
    );
}
