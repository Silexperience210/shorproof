//! Signature-operation counting, as Core's `GetTransactionSigOpCost`.
//! P2MR (witness v2) and Taproot spends count no sigops: their scripts are
//! limited by the validation budget instead.

use bitcoin::{Transaction, TxOut};

use crate::flags::{self, Flags};
use crate::opcodes::*;
use crate::script::{get_op, is_p2sh, is_push_only, witness_program};

pub const WITNESS_SCALE_FACTOR: u64 = 4;

/// `CScript::GetSigOpCount(fAccurate)`.
pub fn sig_op_count(script: &[u8], accurate: bool) -> u64 {
    let mut n = 0;
    let mut pc = 0;
    let mut last = OP_INVALIDOPCODE;
    while pc < script.len() {
        let Some(ins) = get_op(script, &mut pc) else {
            break;
        };
        match ins.opcode {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => n += 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                n += if accurate && (OP_1..=OP_16).contains(&last) {
                    (last - OP_1 + 1) as u64
                } else {
                    20
                }
            }
            _ => {}
        }
        last = ins.opcode;
    }
    n
}

/// The last data push of a push-only scriptSig (Core reads the P2SH redeem
/// script this way), or `None` if the scriptSig has a non-push opcode.
fn last_push(script_sig: &[u8]) -> Option<Vec<u8>> {
    let mut pc = 0;
    let mut data = Vec::new();
    while pc < script_sig.len() {
        let ins = get_op(script_sig, &mut pc)?;
        if ins.opcode > OP_16 {
            return None;
        }
        data = ins.data.to_vec();
    }
    Some(data)
}

/// `CScript::GetSigOpCount(scriptSig)` for a P2SH output: the redeem
/// script's accurate count.
fn p2sh_sig_op_count(spk: &[u8], script_sig: &[u8]) -> u64 {
    if !is_p2sh(spk) {
        return sig_op_count(spk, true);
    }
    match last_push(script_sig) {
        Some(redeem) => sig_op_count(&redeem, true),
        None => 0,
    }
}

/// `GetLegacySigOpCount`: every scriptSig and scriptPubKey of the
/// transaction, counted inaccurately.
pub fn legacy_sig_op_count(tx: &Transaction) -> u64 {
    tx.input
        .iter()
        .map(|i| sig_op_count(i.script_sig.as_bytes(), false))
        .chain(
            tx.output
                .iter()
                .map(|o| sig_op_count(o.script_pubkey.as_bytes(), false)),
        )
        .sum()
}

fn witness_sig_ops(version: u8, program: &[u8], witness: &bitcoin::Witness) -> u64 {
    if version == 0 {
        if program.len() == 20 {
            return 1;
        }
        if program.len() == 32 {
            if let Some(script) = witness.last() {
                return sig_op_count(script, true);
            }
        }
    }
    0
}

fn count_witness_sig_ops(
    script_sig: &[u8],
    spk: &[u8],
    witness: &bitcoin::Witness,
    f: Flags,
) -> u64 {
    if f & flags::WITNESS == 0 {
        return 0;
    }
    if let Some((v, p)) = witness_program(spk) {
        return witness_sig_ops(v, p, witness);
    }
    if is_p2sh(spk) && is_push_only(script_sig) {
        if let Some(redeem) = last_push(script_sig) {
            if let Some((v, p)) = witness_program(&redeem) {
                return witness_sig_ops(v, p, witness);
            }
        }
    }
    0
}

/// `GetTransactionSigOpCost`. `spent[i]` is the output spent by input `i`
/// (ignored for a coinbase).
pub fn transaction_sig_op_cost(tx: &Transaction, spent: &[TxOut], f: Flags) -> u64 {
    let mut cost = legacy_sig_op_count(tx) * WITNESS_SCALE_FACTOR;
    if tx.is_coinbase() {
        return cost;
    }
    if f & flags::P2SH != 0 {
        for (i, o) in tx.input.iter().zip(spent) {
            if is_p2sh(o.script_pubkey.as_bytes()) {
                cost += p2sh_sig_op_count(o.script_pubkey.as_bytes(), i.script_sig.as_bytes())
                    * WITNESS_SCALE_FACTOR;
            }
        }
    }
    for (i, o) in tx.input.iter().zip(spent) {
        cost += count_witness_sig_ops(
            i.script_sig.as_bytes(),
            o.script_pubkey.as_bytes(),
            &i.witness,
            f,
        );
    }
    cost
}

/// P2SH sigops of the inputs, without the scale factor (Core's
/// `GetP2SHSigOpCount`, used by relay policy).
pub fn p2sh_sig_op_count_tx(tx: &Transaction, spent: &[TxOut]) -> u64 {
    if tx.is_coinbase() {
        return 0;
    }
    tx.input
        .iter()
        .zip(spent)
        .filter(|(_, o)| is_p2sh(o.script_pubkey.as_bytes()))
        .map(|(i, o)| p2sh_sig_op_count(o.script_pubkey.as_bytes(), i.script_sig.as_bytes()))
        .sum()
}

/// BIP54 per-transaction count (relay policy): every scriptSig accurately,
/// plus each spent scriptPubKey with its P2SH redeem script.
pub fn bip54_sig_ops(tx: &Transaction, spent: &[TxOut]) -> u64 {
    tx.input
        .iter()
        .zip(spent)
        .map(|(i, o)| {
            sig_op_count(i.script_sig.as_bytes(), true)
                + p2sh_sig_op_count(o.script_pubkey.as_bytes(), i.script_sig.as_bytes())
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_like_core() {
        // Core's sigopcount_tests.cpp "GetSigOpCount".
        assert_eq!(sig_op_count(&[], false), 0);
        let s1 = [OP_1, 0x01, 0x00, 0x01, 0x00, OP_1 + 1, OP_CHECKMULTISIG];
        assert_eq!(sig_op_count(&s1, true), 2);
        assert_eq!(sig_op_count(&s1, false), 20);
        let mut s2 = vec![OP_IF, OP_CHECKSIG, OP_ENDIF];
        s2.extend_from_slice(&s1);
        assert_eq!(sig_op_count(&s2, true), 3);
        assert_eq!(sig_op_count(&s2, false), 21);
        // A truncated push stops the count.
        assert_eq!(sig_op_count(&[OP_CHECKSIG, 0x05, 0x00], false), 1);
    }
}
