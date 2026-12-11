//! Run SHRINCSnet's relay policy ([`shorproof::policy::check`]) on every
//! transaction mined on SHRINCSnet (from a `blk*.dat`-style file), and count
//! the reject reasons. Mined transactions went through a SHRINCSnet Core
//! mempool, so they should all be standard.
//!
//! `cargo run --release --features parallel --example policy_scan -- FILE`
use std::collections::{BTreeMap, HashMap};

use bitcoin::{OutPoint, TxOut};
use shorproof::chain::{BlockReader, Chain, Checks, Params};

fn main() {
    let path = std::env::args().nth(1).expect("usage: policy_scan FILE");
    let params = Params::shrincsnet();
    let f = std::io::BufReader::with_capacity(1 << 22, std::fs::File::open(&path).unwrap());
    let mut chain = Chain::new(params.clone());
    let (mut n, mut reasons) = (0usize, BTreeMap::<String, usize>::new());
    let mut examples = BTreeMap::<String, String>::new();
    for b in BlockReader::new(f, params.magic).skip(1) {
        let b = b.unwrap();
        let mut local: HashMap<OutPoint, TxOut> = HashMap::new();
        let height = chain.height() + 1;
        let tripped = chain.tripwire().is_some();
        for tx in &b.txdata {
            if !tx.is_coinbase() {
                let spent: Vec<TxOut> = tx
                    .input
                    .iter()
                    .map(|i| {
                        local
                            .get(&i.previous_output)
                            .cloned()
                            .or_else(|| chain.coin(&i.previous_output).map(|c| c.txout.clone()))
                            .expect("input")
                    })
                    .collect();
                n += 1;
                if let Err(e) =
                    shorproof::policy::check(tx, &spent, height >= params.p2mr_height, tripped)
                {
                    *reasons.entry(e.reason.to_string()).or_default() += 1;
                    examples
                        .entry(e.reason.to_string())
                        .or_insert(format!("{} at {height}: {e}", tx.compute_txid()));
                }
            }
            let txid = tx.compute_txid();
            for (k, o) in tx.output.iter().enumerate() {
                local.insert(OutPoint::new(txid, k as u32), o.clone());
            }
        }
        chain.connect_block(&b, Checks::default()).unwrap();
    }
    println!("{n} mined transactions checked against SHRINCSnet relay policy");
    for (r, c) in &reasons {
        println!("  {c} non-standard: {r}  e.g. {}", examples[r]);
    }
    if reasons.is_empty() {
        println!("  all standard");
    }
}
