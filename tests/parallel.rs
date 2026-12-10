//! `verify_transactions_parallel` must give exactly the sequential answer.
#![cfg(feature = "parallel")]

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use shorproof::error::ScriptError;
use shorproof::flags;
use shorproof::opcodes::*;
use shorproof::script::push_data;
use shorproof::{VerifyError, ctv, verify_transaction, verify_transactions_parallel};

/// A transaction with `n` bare-CTV inputs, each committing to this exact tx.
fn ctv_tx(seed: u8, n: usize) -> (Transaction, Vec<TxOut>) {
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: (0..n)
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([seed; 32]),
                    vout: i as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1000 + seed as u64),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let spent = (0..n)
        .map(|i| {
            let mut spk = Vec::new();
            push_data(&mut spk, &ctv::template_hash(&tx, i as u32));
            spk.push(OP_CHECKTEMPLATEVERIFY);
            TxOut {
                value: Amount::from_sat(5000),
                script_pubkey: ScriptBuf::from_bytes(spk),
            }
        })
        .collect();
    (tx, spent)
}

#[test]
fn parallel_matches_sequential() {
    let fl = flags::MANDATORY | flags::CHECKTEMPLATEVERIFY;
    let mut batch: Vec<(Transaction, Vec<TxOut>)> =
        (0..40).map(|s| ctv_tx(s, 1 + (s as usize % 5))).collect();
    {
        let items: Vec<(&Transaction, &[TxOut])> =
            batch.iter().map(|(t, s)| (t, s.as_slice())).collect();
        assert_eq!(verify_transactions_parallel(&items, fl), Ok(()));
    }

    // Break input 2 of tx 17 and input 0 of tx 31: the lowest one is reported.
    batch[31].0.output[0].value = Amount::from_sat(1);
    batch[17].1[2].script_pubkey = {
        let mut spk = Vec::new();
        push_data(&mut spk, &[0x11; 32]);
        spk.push(OP_CHECKTEMPLATEVERIFY);
        ScriptBuf::from_bytes(spk)
    };
    let items: Vec<(&Transaction, &[TxOut])> =
        batch.iter().map(|(t, s)| (t, s.as_slice())).collect();
    for _ in 0..20 {
        assert_eq!(
            verify_transactions_parallel(&items, fl),
            Err((
                17,
                VerifyError::Script {
                    input: 2,
                    error: ScriptError::TemplateMismatch
                }
            ))
        );
    }
    for (t, s) in &items {
        let seq = verify_transaction(t, s, fl);
        let par = verify_transactions_parallel(&[(*t, *s)], fl).map_err(|(_, e)| e);
        assert_eq!(seq, par);
    }
}
