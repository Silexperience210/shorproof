//! The SHRINCSnet node over the P2P protocol, against a mock peer: initial
//! sync of the real chain, restart from the data directory, a
//! reorganisation, and an invalid block.

mod common;

use common::*;
use shorproof::chain::{Chain, Checks, Params};
use shorproof::node::{Config, run};

fn config(params: Params, dir: &std::path::Path, peer: String) -> Config {
    Config {
        params,
        data_dir: Some(dir.to_path_buf()),
        peers: vec![peer],
        import: vec![],
        reverify: false,
        exit_when_synced: true,
        offline: false,
    }
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("shorproof-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn syncs_the_real_chain_over_p2p_then_restarts_from_disk() {
    let chain = real_chain();
    let tip = chain.last().unwrap().block_hash();
    let p = Params::shrincsnet();
    let dir = tmp("real");
    let (addr, h) = serve(chain.clone(), p.magic);
    let s = run(config(p.clone(), &dir, addr)).unwrap();
    h.join().ok();
    assert_eq!((s.height, s.tip, s.tripwire), (555, tip, None));
    assert!(s.rejected.is_empty());
    let status = std::fs::read_to_string(dir.join("status.json")).unwrap();
    assert!(
        status.contains(&tip.to_string()) && status.contains("\"synced\":true"),
        "{status}"
    );
    // Restart: the blocks come from disk, the peer has nothing new.
    let (addr, h) = serve(chain, p.magic);
    let s = run(config(p, &dir, addr)).unwrap();
    h.join().ok();
    assert_eq!((s.height, s.tip), (555, tip));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn reorganises_to_the_longer_chain() {
    let p = test_params();
    let g = p.genesis.clone();
    let a: Vec<_> = std::iter::once(g.clone())
        .chain(empty_chain(&g.header, 1, 5))
        .collect();
    // B forks after height 3 and is longer; its blocks differ from A's.
    let mut b: Vec<_> = a[..4].to_vec();
    let mut prev = b[3].header;
    for h in 4..=7 {
        let blk = make_block(&prev, h, vec![], 50 * 100_000_000, prev.time + 151);
        prev = blk.header;
        b.push(blk);
    }
    assert_ne!(a[4].block_hash(), b[4].block_hash());
    let dir = tmp("reorg");
    let (addr, h) = serve(a.clone(), p.magic);
    let s = run(config(p.clone(), &dir, addr)).unwrap();
    h.join().ok();
    assert_eq!((s.height, s.tip), (5, a[5].block_hash()));
    let (addr, h) = serve(b.clone(), p.magic);
    let s = run(config(p.clone(), &dir, addr)).unwrap();
    h.join().ok();
    assert_eq!((s.height, s.tip), (7, b[7].block_hash()));
    // The data directory now holds chain B.
    let mut cfg = config(p.clone(), &dir, String::new());
    cfg.offline = true;
    assert_eq!(run(cfg).unwrap().tip, b[7].block_hash());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn rejects_an_invalid_block_and_stays_on_the_valid_chain() {
    let p = test_params();
    let g = p.genesis.clone();
    let mut c: Vec<_> = std::iter::once(g.clone())
        .chain(empty_chain(&g.header, 1, 3))
        .collect();
    // Block 4 pays its miner one satoshi too much; block 5 builds on it.
    let prev = c[3].header;
    let bad = make_block(&prev, 4, vec![], 50 * 100_000_000 + 1, prev.time + 150);
    let next = make_block(
        &bad.header,
        5,
        vec![],
        50 * 100_000_000,
        bad.header.time + 150,
    );
    let bad_hash = bad.block_hash();
    c.push(bad);
    c.push(next);
    let dir = tmp("invalid");
    let (addr, h) = serve(c.clone(), p.magic);
    let s = run(config(p.clone(), &dir, addr)).unwrap();
    h.join().ok();
    assert_eq!((s.height, s.tip), (3, c[3].block_hash()));
    assert_eq!(s.rejected.len(), 1);
    assert_eq!(s.rejected[0].0, bad_hash);
    assert!(
        s.rejected[0].1.starts_with("bad-cb-amount"),
        "{:?}",
        s.rejected
    );
    // Sanity: the same block is rejected by the chain directly.
    let mut chain = Chain::new(p);
    for b in &c[1..4] {
        chain.connect_block(b, Checks::default()).unwrap();
    }
    assert_eq!(
        chain
            .connect_block(&c[4], Checks::default())
            .unwrap_err()
            .reason,
        "bad-cb-amount"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn headers_are_checked_before_any_block_is_requested() {
    use shorproof::chain::pow::check_proof_of_work;
    use shorproof::node::Node;
    let p = test_params();
    let g = p.genesis.header;
    let good = empty_chain(&g, 1, 2);
    // A header whose hash misses the target.
    let mut bad_pow = good[0].header;
    while check_proof_of_work(
        &bad_pow.block_hash(),
        bad_pow.bits.to_consensus(),
        &p.pow_limit,
    ) {
        bad_pow.nonce += 1;
    }
    let e = Node::new(p.clone()).on_headers(&[bad_pow]).unwrap_err();
    assert!(e.contains("high-hash"), "{e}");
    // Wrong difficulty bits (with a valid proof of work for them).
    let mut bad_bits = good[0].header;
    bad_bits.bits = bitcoin::CompactTarget::from_consensus(0x207ffffe);
    grind(&mut bad_bits);
    let e = Node::new(p.clone()).on_headers(&[bad_bits]).unwrap_err();
    assert!(e.contains("bad-diffbits"), "{e}");
    // A header that does not connect.
    let e = Node::new(p.clone())
        .on_headers(&[good[1].header])
        .unwrap_err();
    assert!(e.contains("does not connect"), "{e}");
    // Good headers are accepted; fewer than 2000 means no more to ask for.
    let mut n = Node::new(p);
    assert_eq!(n.on_headers(&[good[0].header, good[1].header]), Ok(false));
}
