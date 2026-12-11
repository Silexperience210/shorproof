//! SHRINCSnet relay policy ([`shorproof::policy`]): the P2MR rules and the
//! Core rules around them. Every rejected case is valid by consensus, to
//! show that policy only narrows consensus.

mod common;

use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use common::*;
use shorproof::flags;
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::policy::{self, MAX_STANDARD_P2MR_ECC_STACK_ITEM_SIZE as ECC_MAX};

/// Leaf 0 (0xc2) and leaf 1 (0xc4) both `OP_DROP OP_1`: each takes one
/// witness item of any size.
fn drop_tree() -> Tree {
    Tree::branch(
        Tree::leaf_with_version(0xc2, vec![OP_DROP, OP_1]),
        Tree::leaf_with_version(0xc4, vec![OP_DROP, OP_1]),
    )
}

fn drop_spk() -> ScriptBuf {
    ScriptBuf::from_bytes(p2mr::script_pubkey(&drop_tree().hash()))
}

fn prevout() -> OutPoint {
    OutPoint::new(Txid::from_byte_array([5; 32]), 0)
}

/// Spend a 100,000-sat `drop_tree` output through `leaf` with `item`.
fn drop_spend(leaf: usize, item: Vec<u8>, extra: &[Vec<u8>]) -> (Transaction, Vec<TxOut>) {
    let t = drop_tree();
    let mut w = vec![
        item,
        t.leaves()[leaf].1.to_vec(),
        t.control_blocks().unwrap()[leaf].clone(),
    ];
    w.extend_from_slice(extra);
    let tx = spend(
        &[(prevout(), Witness::from_slice(&w))],
        vec![out(90_000, anyone_spk())],
    );
    (tx, vec![out(100_000, drop_spk())])
}

fn reason(tx: &Transaction, spent: &[TxOut], tripped: bool) -> Result<(), &'static str> {
    policy::check(tx, spent, true, tripped).map_err(|e| e.reason)
}

/// Valid by SHRINCSnet consensus (with or without the Tripwire flag).
fn consensus_ok(tx: &Transaction, spent: &[TxOut], tripped: bool) -> bool {
    let mut f = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    if tripped {
        f |= flags::P2MR_ECC_DISABLED;
    }
    shorproof::verify_transaction(tx, spent, f).is_ok()
}

#[test]
fn ecc_leaf_witness_items_are_capped_at_197_bytes() {
    let (tx, spent) = drop_spend(1, vec![7; ECC_MAX], &[]);
    assert_eq!(reason(&tx, &spent, false), Ok(()));
    let (tx, spent) = drop_spend(1, vec![7; ECC_MAX + 1], &[]);
    assert_eq!(reason(&tx, &spent, false), Err("bad-witness-nonstandard"));
    assert!(consensus_ok(&tx, &spent, false));
    // No such cap in the PQC leaf (SHRINCS signatures reach 5,778 bytes).
    let (tx, spent) = drop_spend(0, vec![7; 520], &[]);
    assert_eq!(reason(&tx, &spent, false), Ok(()));
}

#[test]
fn p2mr_annex_is_not_standard() {
    let (tx, spent) = drop_spend(0, vec![1], &[vec![ANNEX, 1, 2]]);
    assert!(consensus_ok(&tx, &spent, false));
    assert_eq!(reason(&tx, &spent, false), Err("bad-witness-nonstandard"));
}
const ANNEX: u8 = 0x50;

#[test]
fn tripwire_stops_relay_of_ecc_leaf_spends() {
    let (ecc, spent) = drop_spend(1, vec![1], &[]);
    assert_eq!(reason(&ecc, &spent, false), Ok(()));
    assert_eq!(
        reason(&ecc, &spent, true),
        Err("mempool-script-verify-flag-failed")
    );
    assert!(!consensus_ok(&ecc, &spent, true));
    let (pqc, spent) = drop_spend(0, vec![1], &[]);
    assert_eq!(reason(&pqc, &spent, true), Ok(()));
}

#[test]
fn outputs_inputs_and_dust() {
    let base = |outs: Vec<TxOut>| drop_spend_outs(outs);
    // P2MR outputs are standard; so are future witness versions as outputs.
    let v3 = ScriptBuf::from_bytes([&[OP_1 + 2, 32][..], &[1; 32]].concat());
    assert_eq!(
        base(vec![out(10_000, drop_spk()), out(10_000, v3.clone())]),
        Ok(())
    );
    // A bare script is not.
    assert_eq!(
        base(vec![out(10_000, ScriptBuf::from_bytes(vec![OP_1]))]),
        Err("scriptpubkey")
    );
    // Dust (P2MR: below 330 sat) is only relayed in a zero-fee transaction.
    assert_eq!(
        base(vec![out(329, drop_spk()), out(10_000, drop_spk())]),
        Err("dust")
    );
    assert_eq!(base(vec![out(330, drop_spk())]), Ok(()));
    assert_eq!(
        base(vec![out(329, drop_spk()), out(329, drop_spk())]),
        Err("dust")
    );
    // Spending a future witness version is not standard.
    let spent = vec![out(100_000, v3)];
    let tx = spend(
        &[(prevout(), Witness::from_slice(&[[1u8]]))],
        vec![out(90_000, anyone_spk())],
    );
    assert!(consensus_ok(&tx, &spent, false));
    assert_eq!(
        reason(&tx, &spent, false),
        Err("bad-txns-nonstandard-inputs")
    );
}

fn drop_spend_outs(outs: Vec<TxOut>) -> Result<(), &'static str> {
    let (mut tx, spent) = drop_spend(0, vec![1], &[]);
    tx.output = outs;
    reason(&tx, &spent, false)
}

#[test]
fn transaction_level_rules() {
    let (tx, spent) = drop_spend(0, vec![1], &[]);
    let mut v4 = tx.clone();
    v4.version = bitcoin::transaction::Version(4);
    assert_eq!(reason(&v4, &spent, false), Err("version"));
    // A 64-byte-ish transaction: below 65 bytes without witness.
    let mut small = tx.clone();
    small.output = vec![out(90_000, ScriptBuf::from_bytes(vec![OP_RETURN]))];
    assert_eq!(reason(&small, &spent, false), Err("tx-size-small"));
    // scriptSig must be push-only.
    let mut sig = tx.clone();
    sig.input[0].script_sig = ScriptBuf::from_bytes(vec![OP_1, OP_DROP]);
    assert_eq!(reason(&sig, &spent, false), Err("scriptsig-not-pushonly"));
    // OP_RETURN data: up to 100,000 bytes in total by default.
    let mut data = tx.clone();
    let mut d = vec![OP_RETURN];
    shorproof::script::push_data(&mut d, &[0; 520]);
    data.output.push(out(0, ScriptBuf::from_bytes(d)));
    assert_eq!(reason(&data, &spent, false), Ok(()));
    // Standard flags apply to scripts too: e.g. an unknown leaf version.
    let odd = Tree::branch(
        Tree::leaf_with_version(0xc6, vec![OP_1]),
        Tree::leaf_with_version(0xc2, vec![OP_1]),
    );
    let spent = vec![out(
        100_000,
        ScriptBuf::from_bytes(p2mr::script_pubkey(&odd.hash())),
    )];
    let w = Witness::from_slice(&[
        odd.leaves()[0].1.to_vec(),
        odd.control_blocks().unwrap()[0].clone(),
    ]);
    let tx = spend(&[(prevout(), w)], vec![out(90_000, anyone_spk())]);
    assert!(consensus_ok(&tx, &spent, false));
    assert_eq!(
        reason(&tx, &spent, false),
        Err("mempool-script-verify-flag-failed")
    );
}

#[test]
fn a_non_standard_transaction_is_still_valid_in_a_block() {
    use shorproof::chain::{Chain, Checks};
    let mut chain = Chain::new(test_params());
    let g = chain.tip_header();
    let blocks = empty_chain(&g, 1, 101);
    for b in &blocks {
        chain.connect_block(b, Checks::default()).unwrap();
    }
    let cb = OutPoint::new(blocks[0].txdata[0].compute_txid(), 0);
    let fund = spend(
        &[(cb, leaf_witness(&anyone_tree(), 0))],
        vec![out(100_000, drop_spk())],
    );
    let fid = fund.compute_txid();
    let (mut big, _) = drop_spend(1, vec![7; ECC_MAX + 50], &[]);
    big.input[0].previous_output = OutPoint::new(fid, 0);
    assert_eq!(
        reason(&big, &[out(100_000, drop_spk())], false),
        Err("bad-witness-nonstandard")
    );
    let tip = chain.tip_header();
    let fees = 50 * 100_000_000 - 100_000 + 10_000;
    let b = make_block(
        &tip,
        102,
        vec![fund, big],
        50 * 100_000_000 + fees,
        tip.time + 150,
    );
    chain.connect_block(&b, Checks::default()).unwrap();
}
