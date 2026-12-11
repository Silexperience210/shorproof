//! Block validation ([`shorproof::chain`]): the real SHRINCSnet chain from
//! genesis, then one test per consensus rule on a test signet, including
//! the Tripwire and reorganisations.

mod common;

use bitcoin::hashes::Hash;
use bitcoin::{Block, OutPoint, Sequence, Transaction};
use common::*;
use shorproof::chain::{Chain, Checks, Params, signet};

const COIN: u64 = 100_000_000;

#[test]
fn real_shrincsnet_chain_from_genesis() {
    let blocks = real_chain();
    assert_eq!(blocks.len(), 556);
    let mut chain = Chain::new(Params::shrincsnet());
    assert_eq!(blocks[0].block_hash(), chain.tip_hash());
    let (mut c2, mut c4) = (0, 0);
    for b in &blocks[1..] {
        let s = chain.connect_block(b, Checks::default()).unwrap();
        c2 += s.p2mr_inputs[1];
        c4 += s.p2mr_inputs[2];
    }
    assert_eq!(chain.height(), 555);
    // Block 555 as published by mempool.shrincsnet.com.
    assert_eq!(
        chain.tip_hash().to_string(),
        "000002b30e6da12c292c11dfca95eed54e68101446fc37928b9f8e14e192d976"
    );
    assert_eq!(
        (c2, c4),
        (98, 25),
        "P2MR spends: PQC leaf 0xc2, ECC leaf 0xc4"
    );
    assert_eq!(chain.tripwire(), None);
    assert_eq!(chain.utxo_total(), 555 * 50 * COIN);
}

#[test]
fn real_blocks_tampered() {
    let blocks = real_chain();
    let mut chain = Chain::new(Params::shrincsnet());
    for b in &blocks[1..551] {
        chain.connect_block(b, Checks::default()).unwrap();
    }
    let reject = |chain: &mut Chain, b: &Block| {
        chain
            .connect_block(b, Checks::default())
            .unwrap_err()
            .reason
    };

    // Block 551 spends P2MR outputs through both leaf versions.
    let good = blocks[551].clone();
    // One witness byte changed: the witness commitment no longer matches.
    let mut b = good.clone();
    let w: Vec<Vec<u8>> = b.txdata[1].input[0]
        .witness
        .iter()
        .map(|e| e.to_vec())
        .collect();
    let mut w2 = w.clone();
    w2[0][10] ^= 1;
    b.txdata[1].input[0].witness = bitcoin::Witness::from_slice(&w2);
    assert_eq!(reject(&mut chain, &b), "bad-witness-merkle-match");
    // Any header change breaks the proof of work.
    let mut b = good.clone();
    b.header.time += 1;
    assert_eq!(reject(&mut chain, &b), "high-hash");
    // Out of order.
    assert_eq!(reject(&mut chain, &blocks[553]), "prev-blk-not-tip");
    // The signet signature covers the block: a changed solution fails BIP325
    // (checked directly: the coinbase change would break the merkle root).
    let mut b = good.clone();
    let cb = &mut b.txdata[0];
    let i = signet::witness_commitment_index(cb).unwrap();
    let mut spk = cb.output[i].script_pubkey.to_bytes();
    let n = spk.len();
    spk[n - 5] ^= 1;
    cb.output[i].script_pubkey = bitcoin::ScriptBuf::from_bytes(spk);
    assert!(signet::check_block_solution(
        &good,
        &Params::shrincsnet().challenge
    ));
    assert!(!signet::check_block_solution(
        &b,
        &Params::shrincsnet().challenge
    ));
    // The untouched block still connects.
    chain.connect_block(&good, Checks::default()).unwrap();
}

/// A test chain whose coinbases are mature, and one coinbase outpoint per
/// height to spend.
struct T {
    chain: Chain,
    time: u32,
}

impl T {
    fn block(&mut self, txs: Vec<Transaction>, fees: u64) -> Block {
        self.time += 150;
        make_block(
            &self.chain.tip_header(),
            self.chain.height() + 1,
            txs,
            50 * COIN + fees,
            self.time,
        )
    }

    fn mine(
        &mut self,
        txs: Vec<Transaction>,
        fees: u64,
    ) -> Result<shorproof::chain::BlockStats, String> {
        let b = self.block(txs, fees);
        self.chain
            .connect_block(&b, Checks::default())
            .map_err(|e| e.reason)
    }
}

fn cb_outpoint(b: &Block) -> OutPoint {
    OutPoint::new(b.txdata[0].compute_txid(), 0)
}

/// Mature coinbases to spend in tests.
fn setup() -> (T, Vec<OutPoint>) {
    let mut chain = Chain::new(test_params());
    let g = chain.tip_header();
    let blocks = empty_chain(&g, 1, 110);
    let mut outs = Vec::new();
    for b in &blocks {
        chain.connect_block(b, Checks::default()).unwrap();
        outs.push(cb_outpoint(b));
    }
    let time = chain.tip_header().time;
    (T { chain, time }, outs)
}

fn pay(from: OutPoint, leaf: usize, sats: &[(u64, bitcoin::ScriptBuf)]) -> Transaction {
    spend(
        &[(from, leaf_witness(&anyone_tree(), leaf))],
        sats.iter().map(|(v, s)| out(*v, s.clone())).collect(),
    )
}

#[test]
fn tripwire_disables_the_ecc_leaf_from_the_next_block() {
    let (mut t, cbs) = setup();
    let trip_spk = bitcoin::ScriptBuf::from_bytes(t.chain.params.tripwire_spk.clone());
    // Fund: a Tripwire output and three anyone-can-spend outputs.
    let fund = pay(
        cbs[0],
        0,
        &[
            (1_000, trip_spk),
            (COIN, anyone_spk()),
            (COIN, anyone_spk()),
            (COIN, anyone_spk()),
        ],
    );
    let fid = fund.compute_txid();
    t.mine(vec![fund], 50 * COIN - 1_000 - 3 * COIN).unwrap();
    // Before the Tripwire, the ECC leaf (0xc4) spends.
    let ecc = pay(OutPoint::new(fid, 1), 1, &[(COIN - 1000, anyone_spk())]);
    let s = t.mine(vec![ecc], 1000).unwrap();
    assert_eq!(s.p2mr_inputs, [0, 0, 1, 0]);
    // The block that spends the Tripwire output trips it…
    let trip = spend(
        &[(OutPoint::new(fid, 0), leaf_witness(&tripwire_tree(), 0))],
        vec![out(500, anyone_spk())],
    );
    let s = t.mine(vec![trip], 500).unwrap();
    assert!(s.tripped_tripwire);
    let tripped_at = t.chain.height();
    assert_eq!(t.chain.tripwire().map(|x| x.0), Some(tripped_at));
    assert_ne!(
        t.chain.next_block_flags() & shorproof::flags::P2MR_ECC_DISABLED,
        0
    );
    // …and from the next block on, an ECC-leaf spend is invalid,
    let ecc2 = pay(OutPoint::new(fid, 2), 1, &[(COIN - 1000, anyone_spk())]);
    assert_eq!(
        t.mine(vec![ecc2.clone()], 1000).unwrap_err(),
        "block-script-verify-flag-failed"
    );
    // while the PQC leaf (0xc2) still spends.
    let pqc = pay(OutPoint::new(fid, 2), 0, &[(COIN - 1000, anyone_spk())]);
    t.mine(vec![pqc], 1000).unwrap();
    // Reorganising away the tripping block re-enables the ECC leaf.
    t.chain.disconnect_tip().unwrap();
    t.chain.disconnect_tip().unwrap();
    assert_eq!(t.chain.tripwire(), None);
    t.mine(vec![ecc2], 1000).unwrap();
}

#[test]
fn a_tripwire_spend_before_p2mr_activation_does_not_trip() {
    let mut p = test_params();
    p.p2mr_height = 1_000;
    let mut chain = Chain::new(p);
    let g = chain.tip_header();
    let blocks = empty_chain(&g, 1, 101);
    for b in &blocks {
        chain.connect_block(b, Checks::default()).unwrap();
    }
    // Before activation P2MR outputs are anyone-can-spend witness v2 programs.
    let trip_spk = bitcoin::ScriptBuf::from_bytes(chain.params.tripwire_spk.clone());
    let fund = pay(cb_outpoint(&blocks[0]), 0, &[(1_000, trip_spk)]);
    let fid = fund.compute_txid();
    let tip = chain.tip_header();
    let b = make_block(&tip, 102, vec![fund], 100 * COIN - 1_000, tip.time + 150);
    chain.connect_block(&b, Checks::default()).unwrap();
    let spend_trip = spend(
        &[(OutPoint::new(fid, 0), bitcoin::Witness::new())],
        vec![out(500, anyone_spk())],
    );
    let tip = chain.tip_header();
    let b = make_block(&tip, 103, vec![spend_trip], 50 * COIN + 500, tip.time + 150);
    let s = chain.connect_block(&b, Checks::default()).unwrap();
    assert!(!s.tripped_tripwire);
    assert_eq!(chain.tripwire(), None);
}

#[test]
fn consensus_rules() {
    let (mut t, cbs) = setup();
    // Coinbase maturity: the coinbase of height 101 needs 100 confirmations.
    let young = pay(cbs[100], 0, &[(COIN, anyone_spk())]);
    assert_eq!(
        t.mine(vec![young], 49 * COIN).unwrap_err(),
        "bad-txns-premature-spend-of-coinbase"
    );
    // Coinbase pays one satoshi too much.
    let tx = pay(cbs[1], 0, &[(49 * COIN, anyone_spk())]);
    assert_eq!(
        t.mine(vec![tx.clone()], COIN + 1).unwrap_err(),
        "bad-cb-amount"
    );
    // Spending more than the input.
    let over = pay(cbs[2], 0, &[(51 * COIN, anyone_spk())]);
    assert_eq!(t.mine(vec![over], 0).unwrap_err(), "bad-txns-in-belowout");
    // A missing input.
    let ghost = pay(
        OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0),
        0,
        &[(1, anyone_spk())],
    );
    assert_eq!(
        t.mine(vec![ghost], 0).unwrap_err(),
        "bad-txns-inputs-missingorspent"
    );
    // The same coin twice in one block.
    let a = pay(cbs[3], 0, &[(COIN, anyone_spk())]);
    let mut b = pay(cbs[3], 0, &[(2 * COIN, anyone_spk())]);
    b.version = bitcoin::transaction::Version(1);
    assert_eq!(
        t.mine(vec![a.clone(), b], 0).unwrap_err(),
        "bad-txns-inputs-missingorspent"
    );
    // A chain of spends inside one block is fine.
    let child = pay(
        OutPoint::new(a.compute_txid(), 0),
        0,
        &[(COIN / 2, anyone_spk())],
    );
    t.mine(vec![a, child], 49 * COIN + COIN / 2).unwrap();
    // …but not the other way round.
    let p = pay(cbs[4], 0, &[(COIN, anyone_spk())]);
    let c = pay(
        OutPoint::new(p.compute_txid(), 0),
        0,
        &[(COIN / 2, anyone_spk())],
    );
    assert_eq!(
        t.mine(vec![c, p], 0).unwrap_err(),
        "bad-txns-inputs-missingorspent"
    );
    // Absolute lock time: not before the height.
    let mut lt = pay(cbs[5], 0, &[(COIN, anyone_spk())]);
    lt.lock_time = bitcoin::absolute::LockTime::from_consensus(t.chain.height() + 5);
    lt.input[0].sequence = Sequence(0);
    assert_eq!(
        t.mine(vec![lt.clone()], 49 * COIN).unwrap_err(),
        "bad-txns-nonfinal"
    );
    lt.input[0].sequence = Sequence::MAX; // final sequences disable it
    t.mine(vec![lt], 49 * COIN).unwrap();
    // BIP68 relative lock time (version 2): 5 blocks after a fresh output.
    let fresh = pay(cbs[6], 0, &[(COIN, anyone_spk())]);
    let fid = fresh.compute_txid();
    t.mine(vec![fresh], 49 * COIN).unwrap();
    let mut rel = pay(OutPoint::new(fid, 0), 0, &[(COIN / 2, anyone_spk())]);
    rel.input[0].sequence = Sequence(5);
    for _ in 0..4 {
        assert_eq!(
            t.mine(vec![rel.clone()], COIN / 2).unwrap_err(),
            "bad-txns-nonfinal"
        );
        t.mine(vec![], 0).unwrap();
    }
    t.mine(vec![rel], COIN / 2).unwrap();
    // A script failure.
    let mut bad = pay(cbs[7], 0, &[(COIN, anyone_spk())]);
    let mut w: Vec<Vec<u8>> = bad.input[0].witness.iter().map(|e| e.to_vec()).collect();
    w[0] = vec![shorproof::opcodes::OP_0];
    bad.input[0].witness = bitcoin::Witness::from_slice(&w);
    assert_eq!(
        t.mine(vec![bad], 49 * COIN).unwrap_err(),
        "block-script-verify-flag-failed"
    );
}

#[test]
fn block_structure_rules() {
    let (mut t, cbs) = setup();
    let tip = t.chain.tip_header();
    let h = t.chain.height() + 1;
    let tx1 = pay(cbs[0], 0, &[(COIN, anyone_spk())]);
    let tx2 = pay(cbs[1], 0, &[(COIN, anyone_spk())]);
    let fees = 98 * COIN;
    let mtp = t.chain.median_time_past(t.chain.height());
    let mut check = |b: Block| {
        t.chain
            .connect_block(&b, Checks::default())
            .unwrap_err()
            .reason
    };
    // CVE-2012-2459: repeating the last transactions keeps the merkle root.
    let b = make_block_with(
        &tip,
        h,
        vec![tx1.clone(), tx2.clone()],
        50 * COIN + fees,
        tip.time + 150,
        BITS,
        |b| {
            let last = b.txdata.last().unwrap().clone();
            b.txdata.push(last);
        },
    );
    assert_eq!(check(b), "bad-txns-duplicate");
    // Wrong height in the coinbase (BIP34).
    let b = make_block(&tip, h + 1, vec![], 50 * COIN, tip.time + 150);
    assert_eq!(check(b), "bad-cb-height");
    // Old block version.
    let mut b = make_block(&tip, h, vec![], 50 * COIN, tip.time + 150);
    b.header.version = bitcoin::block::Version::from_consensus(3);
    grind(&mut b.header);
    assert!(check(b).starts_with("bad-version"));
    // Timestamp not after the median of the last 11 blocks.
    let b = make_block(&tip, h, vec![], 50 * COIN, mtp);
    assert_eq!(check(b), "time-too-old");
    // Wrong difficulty bits.
    let b = make_block_with(
        &tip,
        h,
        vec![],
        50 * COIN,
        tip.time + 150,
        0x207ffffe,
        |_| {},
    );
    assert_eq!(check(b), "bad-diffbits");
    // Too many legacy sigops (> 20,000 counted in output scripts). This is a
    // context-free check: it fires before the (missing) input is looked up.
    let ghost = OutPoint::new(bitcoin::Txid::from_byte_array([2; 32]), 0);
    let mut big = pay(ghost, 0, &[(COIN, anyone_spk())]);
    for _ in 0..3 {
        big.output.push(out(
            0,
            bitcoin::ScriptBuf::from_bytes(vec![shorproof::opcodes::OP_CHECKSIG; 7000]),
        ));
    }
    let b = make_block(&tip, h, vec![big], 50 * COIN + 49 * COIN, tip.time + 150);
    assert_eq!(check(b), "bad-blk-sigops");
    // Future timestamps are refused when the clock is known.
    let b = make_block(&tip, h, vec![], 50 * COIN, tip.time + 150);
    let e = t
        .chain
        .connect_block(
            &b,
            Checks {
                scripts: true,
                now: Some(tip.time - 7200),
            },
        )
        .unwrap_err();
    assert_eq!(e.reason, "time-too-new");
    t.chain.connect_block(&b, Checks::default()).unwrap();
}

#[test]
fn signet_challenge_is_enforced() {
    // A signet whose challenge is OP_FALSE: no block can be valid.
    let mut p = test_params();
    p.challenge = vec![shorproof::opcodes::OP_0];
    let mut chain = Chain::new(p);
    let g = chain.tip_header();
    let b = make_block(&g, 1, vec![], 50 * COIN, g.time + 150);
    assert_eq!(
        chain
            .connect_block(&b, Checks::default())
            .unwrap_err()
            .reason,
        "bad-signet-blksig"
    );
}

#[test]
fn disconnect_restores_the_utxo_set() {
    let (mut t, cbs) = setup();
    let before = (
        t.chain.utxo_count(),
        t.chain.utxo_total(),
        t.chain.tip_hash(),
    );
    let a = pay(cbs[0], 0, &[(COIN, anyone_spk()), (2 * COIN, anyone_spk())]);
    let b = pay(
        OutPoint::new(a.compute_txid(), 1),
        0,
        &[(COIN, anyone_spk())],
    );
    t.mine(vec![a.clone(), b], 48 * COIN).unwrap();
    let c = pay(
        OutPoint::new(a.compute_txid(), 0),
        0,
        &[(COIN / 2, anyone_spk())],
    );
    t.mine(vec![c], COIN / 2).unwrap();
    assert!(t.chain.coin(&cbs[0]).is_none());
    t.chain.disconnect_tip().unwrap();
    t.chain.disconnect_tip().unwrap();
    assert_eq!(
        (
            t.chain.utxo_count(),
            t.chain.utxo_total(),
            t.chain.tip_hash()
        ),
        before
    );
    assert!(t.chain.coin(&cbs[0]).is_some());
    assert!(t.chain.coin(&OutPoint::new(a.compute_txid(), 0)).is_none());
}

#[test]
fn difficulty_retarget() {
    // A 20-block retarget interval so that the test reaches one.
    let mut p = test_params();
    p.pow_target_spacing = 1;
    p.pow_target_timespan = 20;
    let mut chain = Chain::new(p.clone());
    let mut prev = chain.tip_header();
    for h in 1..20 {
        let b = make_block(&prev, h, vec![], 50 * COIN, prev.time + 1);
        chain.connect_block(&b, Checks::default()).unwrap();
        prev = b.header;
    }
    // Inside the interval the bits stay the same.
    let view = |h: u32| chain.header(h).unwrap();
    assert_eq!(shorproof::chain::next_work_required(&p, &view, 18), BITS);
    // 19 s for a 20 s target: the target drops (harder) at the retarget.
    let first = chain.header(0).unwrap().time as i64;
    let expect = shorproof::chain::pow::calculate_next_work_required(
        BITS,
        prev.time as i64,
        first,
        20,
        &p.pow_limit,
    );
    assert_ne!(expect, BITS);
    let view = |h: u32| chain.header(h).unwrap();
    assert_eq!(shorproof::chain::next_work_required(&p, &view, 19), expect);
    let wrong = make_block_with(
        &prev,
        20,
        vec![],
        50 * COIN,
        prev.time + 1,
        BITS ^ 1,
        |_| {},
    );
    assert_eq!(
        chain
            .connect_block(&wrong, Checks::default())
            .unwrap_err()
            .reason,
        "bad-diffbits"
    );
    let right = make_block_with(&prev, 20, vec![], 50 * COIN, prev.time + 1, expect, |_| {});
    chain.connect_block(&right, Checks::default()).unwrap();
}
