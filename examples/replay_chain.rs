//! Validate a whole SHRINCSnet chain from a `blk*.dat`-style file, from
//! genesis, with every script checked, and print a summary.
//!
//! `cargo run --release --features parallel --example replay_chain -- FILE`
use std::time::Instant;

use shorproof::chain::{BlockReader, Chain, Checks, Params};

fn main() {
    let path = std::env::args().nth(1).expect("usage: replay_chain FILE");
    let params = Params::shrincsnet();
    let f = std::io::BufReader::with_capacity(1 << 22, std::fs::File::open(&path).unwrap());
    let mut chain = Chain::new(params.clone());
    let t0 = Instant::now();
    let (mut txs, mut inputs, mut p2mr) = (0usize, 0usize, [0usize; 4]);
    for (n, b) in BlockReader::new(f, params.magic).enumerate() {
        let b = b.unwrap();
        if n == 0 {
            assert_eq!(
                b.block_hash(),
                chain.tip_hash(),
                "file must start at genesis"
            );
            continue;
        }
        match chain.connect_block(&b, Checks::default()) {
            Ok(s) => {
                txs += s.txs;
                inputs += s.inputs;
                for i in 0..4 {
                    p2mr[i] += s.p2mr_inputs[i];
                }
                if std::env::var_os("SHOW_LEAVES").is_some() && s.inputs > 0 {
                    println!("{} p2mr {:?} inputs {}", s.height, s.p2mr_inputs, s.inputs);
                }
                if s.tripped_tripwire {
                    println!("TRIPWIRE tripped at {}", s.height);
                }
                if s.height % 100 == 0 {
                    println!("{} {:?}", s.height, t0.elapsed());
                }
            }
            Err(e) => {
                println!(
                    "block {} {} REJECTED: {e}",
                    chain.height() + 1,
                    b.block_hash()
                );
                std::process::exit(1);
            }
        }
    }
    println!(
        "tip {} {}\ntxs {txs} inputs {inputs} p2mr c0/c2/c4/other {p2mr:?}\nutxos {} total {} sat\ntime {:?}",
        chain.height(),
        chain.tip_hash(),
        chain.utxo_count(),
        chain.utxo_total(),
        t0.elapsed()
    );
}
