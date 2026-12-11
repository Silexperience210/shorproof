//! Relay policy ("standardness") of SHRINCSnet's node, ported from
//! `shrincsnet/bitcoin-dev` @ `d8b7845` (`policy/policy.cpp`,
//! `script/solver.cpp` and the checks of `MemPoolAccept::PreChecks`).
//!
//! These are not consensus rules: a block may contain non-standard
//! transactions. Nodes use them to decide what they relay and mine. The
//! P2MR-specific rules are:
//!
//! * P2MR outputs (witness v2, 32 bytes) are a standard output type;
//! * a P2MR spend must not carry an annex;
//! * in the ECC leaf version (0xc4), every witness item below the script is
//!   at most [`MAX_STANDARD_P2MR_ECC_STACK_ITEM_SIZE`] bytes (the largest
//!   signature there: secp256k1 + P-521 + hash type, 64 + 132 + 1);
//! * the script flags add P2MR (and `P2MR_ECC_DISABLED` once the Tripwire is
//!   tripped) to Core's standard flags: see [`script_flags`].
//!
//! Mempool topology rules (TRUC, package limits, fees, RBF) are out of scope.

use bitcoin::{Transaction, TxOut};

use crate::chain::sigops;
use crate::flags::{self, Flags};
use crate::interpreter::{
    ANNEX_TAG, Checker, ExecData, P2MR_LEAF_ECC, SigVersion, TAPROOT_LEAF_MASK,
    TAPROOT_LEAF_TAPSCRIPT, eval_script,
};
use crate::opcodes::*;
use crate::script::{
    ScriptNum, check_minimal_push, get_op, is_p2sh, is_pay_to_anchor, is_push_only, witness_program,
};
use crate::sighash::TxData;

pub const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;
pub const MIN_STANDARD_TX_NONWITNESS_SIZE: usize = 65;
pub const MAX_P2SH_SIGOPS: u64 = 15;
pub const MAX_STANDARD_TX_SIGOPS_COST: u64 = 80_000 / 5;
pub const MAX_TX_LEGACY_SIGOPS: u64 = 2_500;
pub const MAX_STANDARD_P2WSH_STACK_ITEMS: usize = 100;
pub const MAX_STANDARD_P2WSH_STACK_ITEM_SIZE: usize = 80;
pub const MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE: usize = 80;
pub const MAX_STANDARD_P2WSH_SCRIPT_SIZE: usize = 3600;
pub const MAX_STANDARD_SCRIPTSIG_SIZE: usize = 1650;
pub const MAX_STANDARD_P2MR_ECC_STACK_ITEM_SIZE: usize = 197;
/// `-datacarriersize` default: total bytes of OP_RETURN outputs.
pub const MAX_OP_RETURN_RELAY: usize = (MAX_STANDARD_TX_WEIGHT / 4) as usize;
/// `-dustrelayfee` default, sat per 1000 vbytes.
pub const DUST_RELAY_TX_FEE: u64 = 3000;
pub const MAX_DUST_OUTPUTS_PER_TX: usize = 1;
pub const TX_MIN_STANDARD_VERSION: i32 = 1;
pub const TX_MAX_STANDARD_VERSION: i32 = 3;

/// Output types of Core's `Solver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputType {
    NonStandard,
    PubKey,
    PubKeyHash,
    ScriptHash,
    Multisig { required: u8, keys: u8 },
    NullData,
    WitnessV0KeyHash,
    WitnessV0ScriptHash,
    WitnessV1Taproot,
    WitnessV2P2mr,
    Anchor,
    WitnessUnknown,
}

fn valid_pubkey_size(d: &[u8]) -> bool {
    !d.is_empty()
        && match d[0] {
            2 | 3 => d.len() == 33,
            4 | 6 | 7 => d.len() == 65,
            _ => false,
        }
}

fn script_number(opcode: u8, data: &[u8], min: i64, max: i64) -> Option<i64> {
    let n = if (OP_1..=OP_16).contains(&opcode) {
        (opcode - OP_1 + 1) as i64
    } else if opcode <= OP_PUSHDATA4 {
        if !check_minimal_push(data, opcode) {
            return None;
        }
        ScriptNum::decode(data, true, 4).ok()?.0
    } else {
        return None;
    };
    (min..=max).contains(&n).then_some(n)
}

fn match_multisig(s: &[u8]) -> Option<(u8, u8)> {
    if s.last() != Some(&OP_CHECKMULTISIG) {
        return None;
    }
    let mut pc = 0;
    let first = get_op(s, &mut pc)?;
    let required = script_number(first.opcode, first.data, 1, 20)?;
    let mut keys = 0i64;
    let mut last = None;
    while let Some(ins) = get_op(s, &mut pc) {
        if valid_pubkey_size(ins.data) {
            keys += 1;
        } else {
            last = Some(ins);
            break;
        }
    }
    let last = last?;
    let n = script_number(last.opcode, last.data, required, 20)?;
    (n == keys && pc + 1 == s.len()).then_some((required as u8, n as u8))
}

/// Core's `Solver` (with SHRINCSnet's `WITNESS_V2_P2MR`).
pub fn solve(spk: &[u8]) -> OutputType {
    if is_p2sh(spk) {
        return OutputType::ScriptHash;
    }
    if let Some((v, p)) = witness_program(spk) {
        return match (v, p.len()) {
            (0, 20) => OutputType::WitnessV0KeyHash,
            (0, 32) => OutputType::WitnessV0ScriptHash,
            (1, 32) => OutputType::WitnessV1Taproot,
            (2, 32) => OutputType::WitnessV2P2mr,
            _ if is_pay_to_anchor(v, p) => OutputType::Anchor,
            (0, _) => OutputType::NonStandard,
            _ => OutputType::WitnessUnknown,
        };
    }
    if !spk.is_empty() && spk[0] == OP_RETURN && is_push_only(&spk[1..]) {
        return OutputType::NullData;
    }
    if (spk.len() == 35 || spk.len() == 67)
        && spk[0] as usize == spk.len() - 2
        && spk.last() == Some(&OP_CHECKSIG)
        && valid_pubkey_size(&spk[1..spk.len() - 1])
    {
        return OutputType::PubKey;
    }
    if spk.len() == 25
        && spk[0] == OP_DUP
        && spk[1] == OP_HASH160
        && spk[2] == 20
        && spk[23] == OP_EQUALVERIFY
        && spk[24] == OP_CHECKSIG
    {
        return OutputType::PubKeyHash;
    }
    if let Some((required, keys)) = match_multisig(spk) {
        return OutputType::Multisig { required, keys };
    }
    OutputType::NonStandard
}

fn is_unspendable(spk: &[u8]) -> bool {
    (!spk.is_empty() && spk[0] == OP_RETURN) || spk.len() > 10_000
}

/// Core's `GetDustThreshold` at the default dust relay fee.
pub fn dust_threshold(o: &TxOut) -> u64 {
    let spk = o.script_pubkey.as_bytes();
    if is_unspendable(spk) {
        return 0;
    }
    let mut size = bitcoin::consensus::serialize(o).len() as u64;
    size += if witness_program(spk).is_some() {
        32 + 4 + 1 + 107 / 4 + 4
    } else {
        32 + 4 + 1 + 107 + 4
    };
    (size * DUST_RELAY_TX_FEE).div_ceil(1000)
}

/// Why a transaction is not standard: Core's reject reason, and details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub reason: &'static str,
    pub detail: String,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.reason)
        } else {
            write!(f, "{} ({})", self.reason, self.detail)
        }
    }
}

impl std::error::Error for PolicyError {}

fn no(reason: &'static str, detail: impl Into<String>) -> Result<(), PolicyError> {
    Err(PolicyError {
        reason,
        detail: detail.into(),
    })
}

/// Core's `IsStandardTx` (default options: data carrier on, bare multisig
/// permitted, default dust fee).
pub fn is_standard_tx(tx: &Transaction) -> Result<(), PolicyError> {
    let v = tx.version.0;
    if !(TX_MIN_STANDARD_VERSION..=TX_MAX_STANDARD_VERSION).contains(&v) {
        return no("version", "");
    }
    if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
        return no("tx-size", "");
    }
    for i in &tx.input {
        if i.script_sig.len() > MAX_STANDARD_SCRIPTSIG_SIZE {
            return no("scriptsig-size", "");
        }
        if !is_push_only(i.script_sig.as_bytes()) {
            return no("scriptsig-not-pushonly", "");
        }
    }
    let mut data_left = MAX_OP_RETURN_RELAY;
    for o in &tx.output {
        let spk = o.script_pubkey.as_bytes();
        match solve(spk) {
            OutputType::NonStandard => return no("scriptpubkey", ""),
            OutputType::Multisig { required, keys } => {
                if !(1..=3).contains(&keys) || !(1..=keys).contains(&required) {
                    return no("scriptpubkey", "");
                }
            }
            OutputType::NullData => {
                if spk.len() > data_left {
                    return no("datacarrier", "");
                }
                data_left -= spk.len();
            }
            _ => {}
        }
    }
    let dust = tx
        .output
        .iter()
        .filter(|o| o.value.to_sat() < dust_threshold(o))
        .count();
    if dust > MAX_DUST_OUTPUTS_PER_TX {
        return no("dust", "");
    }
    Ok(())
}

fn push_stack(tx: &Transaction, spent: &[TxOut], n_in: usize) -> Option<Vec<Vec<u8>>> {
    let txdata = TxData::new(tx, spent.to_vec());
    let checker = Checker {
        tx,
        n_in,
        amount: spent[n_in].value.to_sat() as i64,
        txdata: &txdata,
    };
    let mut stack = Vec::new();
    eval_script(
        &mut stack,
        tx.input[n_in].script_sig.as_bytes(),
        flags::NONE,
        &checker,
        SigVersion::Base,
        &mut ExecData::default(),
    )
    .ok()?;
    Some(stack)
}

/// Core's `ValidateInputsStandardness`.
pub fn validate_inputs_standardness(tx: &Transaction, spent: &[TxOut]) -> Result<(), PolicyError> {
    if tx.is_coinbase() {
        return Ok(());
    }
    let bip54 = sigops::bip54_sig_ops(tx, spent);
    if bip54 > MAX_TX_LEGACY_SIGOPS {
        return no(
            "bad-txns-nonstandard-inputs",
            "non-witness sigops exceed bip54 limit",
        );
    }
    for (i, o) in spent.iter().enumerate() {
        match solve(o.script_pubkey.as_bytes()) {
            OutputType::NonStandard => {
                return no(
                    "bad-txns-nonstandard-inputs",
                    format!("input {i} script unknown"),
                );
            }
            OutputType::WitnessUnknown => {
                return no(
                    "bad-txns-nonstandard-inputs",
                    format!("input {i} witness program is undefined"),
                );
            }
            OutputType::ScriptHash => {
                let Some(stack) = push_stack(tx, spent, i) else {
                    return no(
                        "bad-txns-nonstandard-inputs",
                        format!("p2sh scriptsig malformed (input {i})"),
                    );
                };
                let Some(redeem) = stack.last() else {
                    return no(
                        "bad-txns-nonstandard-inputs",
                        format!("input {i} P2SH redeemscript missing"),
                    );
                };
                let n = sigops::sig_op_count(redeem, true);
                if n > MAX_P2SH_SIGOPS {
                    return no(
                        "bad-txns-nonstandard-inputs",
                        format!(
                            "p2sh redeemscript sigops exceed limit (input {i}: {n} > {MAX_P2SH_SIGOPS})"
                        ),
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Core's `IsWitnessStandard`, with SHRINCSnet's P2MR limits.
pub fn is_witness_standard(tx: &Transaction, spent: &[TxOut]) -> bool {
    if tx.is_coinbase() {
        return true;
    }
    for (i, inp) in tx.input.iter().enumerate() {
        if inp.witness.is_empty() {
            continue;
        }
        let mut prev = spent[i].script_pubkey.as_bytes().to_vec();
        if prev == [OP_1, 0x02, 0x4e, 0x73] {
            return false; // witness stuffing on a pay-to-anchor output
        }
        let mut p2sh = false;
        if is_p2sh(&prev) {
            match push_stack(tx, spent, i) {
                Some(s) if !s.is_empty() => prev = s.last().unwrap().clone(),
                _ => return false,
            }
            p2sh = true;
        }
        let Some((version, program)) = witness_program(&prev) else {
            return false;
        };
        let stack: Vec<&[u8]> = inp.witness.iter().collect();
        if version == 0 && program.len() == 32 {
            if stack.last().unwrap().len() > MAX_STANDARD_P2WSH_SCRIPT_SIZE {
                return false;
            }
            let items = stack.len() - 1;
            if items > MAX_STANDARD_P2WSH_STACK_ITEMS {
                return false;
            }
            if stack[..items]
                .iter()
                .any(|e| e.len() > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)
            {
                return false;
            }
        }
        if version == 2 && program.len() == 32 && !p2sh {
            let mut s = stack.as_slice();
            if s.len() >= 3 && s.last().unwrap().first() == Some(&ANNEX_TAG) {
                return false;
            }
            if s.len() >= 2 {
                let cb = s[s.len() - 1];
                s = &s[..s.len() - 2];
                if cb.is_empty() {
                    return false;
                }
                if cb[0] & TAPROOT_LEAF_MASK == P2MR_LEAF_ECC
                    && s.iter()
                        .any(|e| e.len() > MAX_STANDARD_P2MR_ECC_STACK_ITEM_SIZE)
                {
                    return false;
                }
            }
        }
        if version == 1 && program.len() == 32 && !p2sh {
            let mut s = stack.as_slice();
            if s.len() >= 2 && s.last().unwrap().first() == Some(&ANNEX_TAG) {
                return false;
            }
            if s.len() >= 2 {
                let cb = s[s.len() - 1];
                s = &s[..s.len() - 2];
                if cb.is_empty() {
                    return false;
                }
                if cb[0] & TAPROOT_LEAF_MASK == TAPROOT_LEAF_TAPSCRIPT
                    && s.iter()
                        .any(|e| e.len() > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE)
                {
                    return false;
                }
            } else if s.is_empty() {
                return false;
            }
        }
    }
    true
}

/// Script flags for relay: Core's standard flags, plus P2MR in the
/// SHRINCSnet dialect, plus `P2MR_ECC_DISABLED` once the Tripwire is tripped
/// (from then on, 0xc4 spends are neither relayed nor mined).
pub fn script_flags(p2mr_active: bool, tripped: bool) -> Flags {
    let mut f = flags::STANDARD;
    if p2mr_active {
        f |= flags::P2MR | flags::SHRINCSNET;
        if tripped {
            f |= flags::P2MR_ECC_DISABLED;
        }
    }
    f
}

/// Every standardness check of SHRINCSnet's mempool for `tx` spending
/// `spent`, in Core's order, then the scripts with [`script_flags`].
pub fn check(
    tx: &Transaction,
    spent: &[TxOut],
    p2mr_active: bool,
    tripped: bool,
) -> Result<(), PolicyError> {
    if spent.len() != tx.input.len() {
        return no(
            "bad-txns-inputs-missingorspent",
            "one spent output per input",
        );
    }
    if let Err(e) = crate::tx::check_transaction(tx) {
        return no("bad-txns", format!("{e:?}"));
    }
    if tx.is_coinbase() {
        return no("coinbase", "");
    }
    is_standard_tx(tx)?;
    if tx.base_size() < MIN_STANDARD_TX_NONWITNESS_SIZE {
        return no("tx-size-small", "");
    }
    let value_in: u64 = spent.iter().map(|o| o.value.to_sat()).sum();
    let value_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    if value_in < value_out {
        return no("bad-txns-in-belowout", "");
    }
    // Ephemeral dust: a dust output is only relayed in a zero-fee transaction.
    if value_in > value_out
        && tx
            .output
            .iter()
            .any(|o| o.value.to_sat() < dust_threshold(o))
    {
        return no("dust", "dust output in a transaction with fees");
    }
    validate_inputs_standardness(tx, spent)?;
    if tx.input.iter().any(|i| !i.witness.is_empty()) && !is_witness_standard(tx, spent) {
        return no("bad-witness-nonstandard", "");
    }
    let f = script_flags(p2mr_active, tripped);
    let cost = sigops::transaction_sig_op_cost(tx, spent, f);
    if cost > MAX_STANDARD_TX_SIGOPS_COST {
        return no("bad-txns-too-many-sigops", format!("{cost}"));
    }
    crate::tx::verify_transaction(tx, spent, f).map_err(|e| PolicyError {
        reason: "mempool-script-verify-flag-failed",
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solver_types() {
        let p2mr = [&[0x52, 0x20][..], &[7; 32]].concat();
        assert_eq!(solve(&p2mr), OutputType::WitnessV2P2mr);
        assert_eq!(solve(&[0x53, 0x02, 1, 2]), OutputType::WitnessUnknown);
        assert_eq!(solve(&[0x51, 0x02, 0x4e, 0x73]), OutputType::Anchor);
        assert_eq!(solve(&[0x00, 0x03, 1, 2, 3]), OutputType::NonStandard);
        assert_eq!(solve(&[OP_RETURN, 0x01, 0x05]), OutputType::NullData);
        let mut ms = vec![OP_1, 33];
        ms.extend([2u8; 33]);
        ms.extend([OP_1, OP_CHECKMULTISIG]);
        assert_eq!(
            solve(&ms),
            OutputType::Multisig {
                required: 1,
                keys: 1
            }
        );
    }

    #[test]
    fn dust_like_core() {
        let o = |spk: Vec<u8>, v| TxOut {
            value: bitcoin::Amount::from_sat(v),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(spk),
        };
        // 546 sat for P2PKH, 294 for P2WPKH, 330 for P2TR / P2MR.
        let pkh = [
            &[OP_DUP, OP_HASH160, 20][..],
            &[0; 20],
            &[OP_EQUALVERIFY, OP_CHECKSIG],
        ]
        .concat();
        assert_eq!(dust_threshold(&o(pkh, 0)), 546);
        assert_eq!(
            dust_threshold(&o([&[0, 20][..], &[0; 20]].concat(), 0)),
            294
        );
        assert_eq!(
            dust_threshold(&o([&[0x52, 32][..], &[0; 32]].concat(), 0)),
            330
        );
        assert_eq!(dust_threshold(&o(vec![OP_RETURN], 0)), 0);
    }
}
