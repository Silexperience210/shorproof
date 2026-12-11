//! Validates every transaction of sampled blocks (raw block hex + prevouts,
//! as written by a block explorer scrape) with shorproof, and summarizes the
//! P2MR spends by leaf version.
//!
//! `cargo run --release --example verify_blocks -- sample.json [shrincsnet|bip360]`
use std::collections::BTreeMap;

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, Block, ScriptBuf, TxOut};
use shorproof::{flags, verify_transaction};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&args[1]).unwrap()).unwrap();
    let dialect = args.get(2).map(String::as_str).unwrap_or("shrincsnet");
    let fl = flags::MANDATORY
        | flags::P2MR
        | if dialect == "shrincsnet" {
            flags::SHRINCSNET
        } else {
            0
        };
    let (mut txs, mut p2mr_inputs, mut failures, mut tampered, mut caught) = (0, 0, 0, 0, 0);
    let mut leaves: BTreeMap<String, usize> = BTreeMap::new();
    // Optional: `--export FILE` keeps a small sample (every ECC-leaf spend,
    // then PQC-leaf spends spread over the blocks) as a regression fixture.
    let export = args
        .iter()
        .position(|a| a == "--export")
        .map(|i| args[i + 1].clone());
    let mut kept: Vec<serde_json::Value> = Vec::new();
    for b in doc["blocks"].as_array().unwrap() {
        let block: Block = deserialize(&hex::decode(b["raw"].as_str().unwrap()).unwrap()).unwrap();
        let prev = b["prevouts"].as_object().unwrap();
        for tx in &block.txdata {
            let Some(p) = prev.get(&tx.compute_txid().to_string()) else {
                continue;
            };
            let spent: Vec<TxOut> = p
                .as_array()
                .unwrap()
                .iter()
                .map(|o| TxOut {
                    value: Amount::from_sat(o["value"].as_u64().unwrap()),
                    script_pubkey: ScriptBuf::from_bytes(
                        hex::decode(o["spk"].as_str().unwrap()).unwrap(),
                    ),
                })
                .collect();
            txs += 1;
            for (inp, out) in tx.input.iter().zip(&spent) {
                let spk = out.script_pubkey.as_bytes();
                if spk.len() == 34 && spk[0] == 0x52 && spk[1] == 0x20 {
                    p2mr_inputs += 1;
                    let w: Vec<&[u8]> = inp.witness.iter().collect();
                    let annex = w.len() >= 3 && w.last().is_some_and(|e| e.first() == Some(&0x50));
                    let cb = w[w.len() - 1 - annex as usize];
                    let key = format!("leaf {:#04x}, depth {}", cb[0] & 0xfe, (cb.len() - 1) / 32);
                    let ecc = cb[0] & 0xfe == 0xc4;
                    let per_block = kept.iter().filter(|k| k["height"] == b["height"]).count();
                    if export.is_some()
                        && (ecc || per_block < 8)
                        && !kept
                            .iter()
                            .any(|k| k["txid"] == tx.compute_txid().to_string())
                    {
                        kept.push(serde_json::json!({
                            "height": b["height"],
                            "txid": tx.compute_txid().to_string(),
                            "tx": hex::encode(bitcoin::consensus::serialize(tx)),
                            "prevouts": p,
                        }));
                    }
                    *leaves.entry(key).or_default() += 1;
                }
            }
            if let Err(e) = verify_transaction(tx, &spent, fl) {
                failures += 1;
                eprintln!(
                    "REJECTED block {} tx {}: {e:?}",
                    b["height"],
                    tx.compute_txid()
                );
            }
            // Negative control: corrupt the first signature byte of each P2MR
            // input with a non-empty first element; the transaction must fail.
            for (i, out) in spent.iter().enumerate() {
                let spk = out.script_pubkey.as_bytes();
                if !(spk.len() == 34 && spk[0] == 0x52) || tx.input[i].witness.len() < 3 {
                    continue;
                }
                let mut items: Vec<Vec<u8>> =
                    tx.input[i].witness.iter().map(<[u8]>::to_vec).collect();
                if items[0].len() < 64 {
                    continue;
                }
                items[0][10] ^= 0x01;
                let mut bad = tx.clone();
                bad.input[i].witness = bitcoin::Witness::from_slice(&items);
                tampered += 1;
                if verify_transaction(&bad, &spent, fl).is_err() {
                    caught += 1;
                }
            }
        }
    }
    println!(
        "dialect {dialect}: {txs} mined transactions checked, {p2mr_inputs} P2MR inputs, {failures} rejected"
    );
    println!("  tampered signatures rejected: {caught}/{tampered}");
    if let Some(path) = export {
        let doc = serde_json::json!({
            "source": "transactions mined on SHRINCSnet (signet, https://mempool.shrincsnet.com)",
            "fetched_at": doc["fetched_at"],
            "txs": kept,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
        println!("  exported {} transactions to {path}", kept.len());
    }
    for (k, n) in leaves {
        println!("  {k}: {n} inputs");
    }
}
