//! Transaction-level checks: Core's `CheckTransaction` and per-input script
//! verification with shared precomputed data.

use std::collections::HashSet;

use bitcoin::{Transaction, TxOut};

use crate::error::ScriptError;
use crate::flags::Flags;
use crate::interpreter::{Checker, verify_script};
use crate::sighash::TxData;

pub const MAX_MONEY: i64 = 21_000_000 * 100_000_000;
const MAX_BLOCK_WEIGHT: usize = 4_000_000;
const WITNESS_SCALE_FACTOR: usize = 4;

/// Reasons a transaction fails context-free checks (Core's `CheckTransaction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxError {
    NoInputs,
    NoOutputs,
    Oversize,
    NegativeOutput,
    OutputTooLarge,
    TotalTooLarge,
    DuplicateInputs,
    BadCoinbaseLength,
    NullPrevout,
}

pub fn check_transaction(tx: &Transaction) -> Result<(), TxError> {
    if tx.input.is_empty() {
        return Err(TxError::NoInputs);
    }
    if tx.output.is_empty() {
        return Err(TxError::NoOutputs);
    }
    let stripped = tx.base_size();
    if stripped * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT {
        return Err(TxError::Oversize);
    }
    let mut total: i64 = 0;
    for o in &tx.output {
        let v = o.value.to_sat() as i64;
        if v < 0 {
            return Err(TxError::NegativeOutput);
        }
        if v > MAX_MONEY {
            return Err(TxError::OutputTooLarge);
        }
        total += v;
        if !(0..=MAX_MONEY).contains(&total) {
            return Err(TxError::TotalTooLarge);
        }
    }
    let mut seen = HashSet::with_capacity(tx.input.len());
    for i in &tx.input {
        if !seen.insert(i.previous_output) {
            return Err(TxError::DuplicateInputs);
        }
    }
    if tx.is_coinbase() {
        let n = tx.input[0].script_sig.len();
        if !(2..=100).contains(&n) {
            return Err(TxError::BadCoinbaseLength);
        }
    } else if tx.input.iter().any(|i| i.previous_output.is_null()) {
        return Err(TxError::NullPrevout);
    }
    Ok(())
}

/// Why [`verify_transaction`] rejected a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// `spent` must hold exactly one output per input.
    SpentOutputsMismatch { inputs: usize, spent: usize },
    /// Input `input` failed script validation.
    Script { input: usize, error: ScriptError },
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::SpentOutputsMismatch { inputs, spent } => {
                write!(f, "{inputs} inputs but {spent} spent outputs given")
            }
            VerifyError::Script { input, error } => write!(f, "input {input}: {error}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verify every input of `tx` against the outputs it spends (in input order).
/// Precomputed data (sighash midstates, CTV template parts) is built once.
pub fn verify_transaction(
    tx: &Transaction,
    spent: &[TxOut],
    flags: Flags,
) -> Result<(), VerifyError> {
    if spent.len() != tx.input.len() {
        return Err(VerifyError::SpentOutputsMismatch {
            inputs: tx.input.len(),
            spent: spent.len(),
        });
    }
    let txdata = TxData::new(tx, spent.to_vec());
    for (n_in, input) in tx.input.iter().enumerate() {
        let checker = Checker {
            tx,
            n_in,
            amount: spent[n_in].value.to_sat() as i64,
            txdata: &txdata,
        };
        let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
        verify_script(
            input.script_sig.as_bytes(),
            spent[n_in].script_pubkey.as_bytes(),
            &witness,
            flags,
            &checker,
        )
        .map_err(|error| VerifyError::Script { input: n_in, error })?;
    }
    Ok(())
}

/// Verify a batch of transactions (e.g. all of a block's non-coinbase
/// transactions), spreading every input across threads.
///
/// `items[i] = (tx, spent outputs of tx in input order)`. On failure, returns
/// the lowest failing transaction index with its error, so the result does
/// not depend on thread scheduling.
#[cfg(feature = "parallel")]
pub fn verify_transactions_parallel(
    items: &[(&Transaction, &[TxOut])],
    flags: Flags,
) -> Result<(), (usize, VerifyError)> {
    use rayon::prelude::*;

    for (i, (tx, spent)) in items.iter().enumerate() {
        if spent.len() != tx.input.len() {
            return Err((
                i,
                VerifyError::SpentOutputsMismatch {
                    inputs: tx.input.len(),
                    spent: spent.len(),
                },
            ));
        }
    }
    let txdata: Vec<TxData> = items
        .par_iter()
        .map(|(tx, spent)| TxData::new(tx, spent.to_vec()))
        .collect();
    let jobs: Vec<(usize, usize)> = items
        .iter()
        .enumerate()
        .flat_map(|(t, (tx, _))| (0..tx.input.len()).map(move |n| (t, n)))
        .collect();
    let first_failure = jobs.par_iter().find_map_first(|&(t, n_in)| {
        let (tx, spent) = items[t];
        let checker = Checker {
            tx,
            n_in,
            amount: spent[n_in].value.to_sat() as i64,
            txdata: &txdata[t],
        };
        let input = &tx.input[n_in];
        let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
        verify_script(
            input.script_sig.as_bytes(),
            spent[n_in].script_pubkey.as_bytes(),
            &witness,
            flags,
            &checker,
        )
        .err()
        .map(|error| (t, VerifyError::Script { input: n_in, error }))
    });
    match first_failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
